using System.Threading.RateLimiting;
using Npgsql;

namespace SecureLab.Api.Security;

// ЛР 06, розширений варіант: fixed-window rate limiter зі СПІЛЬНИМ станом у PostgreSQL.
// In-memory limiter рахує окремо в кожному екземплярі API — за двох екземплярів квота подвоюється.
// Тут лічильник одного partition-ключа й вікна — один рядок таблиці; інкремент атомарний
// (INSERT … ON CONFLICT DO UPDATE … RETURNING), тож усі екземпляри бачать ту саму квоту.
// TTL: рядок має expires_at = кінець вікна + запас і видаляється під час наступних звернень.
// Режим відмови: якщо сховище недоступне — fail closed (запит відхиляється), подія логуються
// без значень запиту. Таблиця створюється ідемпотентно (CREATE TABLE IF NOT EXISTS) — без EF-моделі.
public sealed class SharedFixedWindowRateLimiter(
    string partitionKey,
    int permitLimit,
    TimeSpan window,
    string connectionString,
    ILogger logger) : RateLimiter
{
    private static int _tableReady;

    public override TimeSpan? IdleDuration => null;

    public override RateLimiterStatistics? GetStatistics() => null;

    // Синхронна спроба без звернення до БД неможлива — middleware переходить до AcquireAsync.
    protected override RateLimitLease AttemptAcquireCore(int permitCount) => Lease.Failed;

    protected override async ValueTask<RateLimitLease> AcquireAsyncCore(int permitCount, CancellationToken cancellationToken)
    {
        var windowSeconds = Math.Max(1, (long)window.TotalSeconds);
        var now = DateTimeOffset.UtcNow;
        var windowId = now.ToUnixTimeSeconds() / windowSeconds;
        var expiresAt = DateTimeOffset.FromUnixTimeSeconds((windowId + 1) * windowSeconds).AddSeconds(windowSeconds);

        try
        {
            await using var connection = new NpgsqlConnection(connectionString);
            await connection.OpenAsync(cancellationToken);

            if (Volatile.Read(ref _tableReady) == 0)
            {
                await using var create = new NpgsqlCommand(
                    "CREATE TABLE IF NOT EXISTS rate_limit_counters (" +
                    "partition_key text NOT NULL, window_id bigint NOT NULL, hits integer NOT NULL, " +
                    "expires_at timestamptz NOT NULL, PRIMARY KEY (partition_key, window_id))", connection);
                await create.ExecuteNonQueryAsync(cancellationToken);
                Volatile.Write(ref _tableReady, 1);
            }

            await using var increment = new NpgsqlCommand(
                "INSERT INTO rate_limit_counters (partition_key, window_id, hits, expires_at) " +
                "VALUES (@key, @window, @permits, @expires) " +
                "ON CONFLICT (partition_key, window_id) DO UPDATE SET hits = rate_limit_counters.hits + @permits " +
                "RETURNING hits", connection);
            increment.Parameters.AddWithValue("key", partitionKey);
            increment.Parameters.AddWithValue("window", windowId);
            increment.Parameters.AddWithValue("permits", permitCount);
            increment.Parameters.AddWithValue("expires", expiresAt);
            var hits = (int)(await increment.ExecuteScalarAsync(cancellationToken))!;

            await using var cleanup = new NpgsqlCommand(
                "DELETE FROM rate_limit_counters WHERE expires_at < now()", connection);
            await cleanup.ExecuteNonQueryAsync(cancellationToken);

            return hits <= permitLimit ? Lease.Acquired : Lease.Failed;
        }
        catch (Exception exception) when (exception is NpgsqlException or TimeoutException or InvalidOperationException)
        {
            logger.LogWarning(
                "Rate limit store unavailable ({ExceptionType}); request rejected (fail closed)", exception.GetType().Name);
            return Lease.Failed;
        }
    }

    private sealed class Lease(bool acquired) : RateLimitLease
    {
        public static readonly Lease Acquired = new(true);
        public static readonly Lease Failed = new(false);

        public override bool IsAcquired => acquired;
        public override IEnumerable<string> MetadataNames => [];

        public override bool TryGetMetadata(string metadataName, out object? metadata)
        {
            metadata = null;
            return false;
        }
    }
}
