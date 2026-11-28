using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.RateLimiting;

namespace SecureLab.Api.Security;

// ЛР 06: hardening, зібраний в одному місці — antiforgery, rate limit пошуку, маршрут токена.
public static class Lab06Hardening
{
    public const string AntiforgeryHeaderName = "X-CSRF-TOKEN";
    public const string AntiforgeryCookieName = ".SecureLab.Antiforgery";
    public const string CsrfTokenRoute = "/api/auth/csrf-token";
    public const string SearchRateLimitPolicy = "search";

    public static void AddLab06Hardening(this WebApplicationBuilder builder)
    {
        // Synchronizer token (cookie + request token у header). Header — контракт клієнт/сервер.
        builder.Services.AddAntiforgery(options =>
        {
            options.HeaderName = AntiforgeryHeaderName;
            options.Cookie.Name = AntiforgeryCookieName;
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.SecurePolicy = builder.Environment.IsDevelopment()
                ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
            // X-Frame-Options: SAMEORIGIN суперечив би CSP frame-ancestors 'none'; захист від framing — CSP.
            options.SuppressXFrameOptionsHeader = true;
        });

        // Rate limit пошуку: ключ — перевірений id користувача (пошук вимагає входу), а не IP
        // (спільний NAT) і не довільний header клієнта. Межі — з конфігурації; типово 30 / 60 с.
        builder.Services.Configure<RateLimiterOptions>(options =>
            options.AddPolicy(SearchRateLimitPolicy, httpContext =>
            {
                var configuration = httpContext.RequestServices.GetRequiredService<IConfiguration>();
                var permitLimit = configuration.GetValue("Auth:SearchRateLimit:PermitLimit", 30);
                var window = TimeSpan.FromSeconds(configuration.GetValue("Auth:SearchRateLimit:WindowSeconds", 60));
                var store = configuration.GetValue("Auth:SearchRateLimit:Store", "Memory");
                var subject = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier)
                    ?? "anon:" + (httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");
                var key = "search:" + subject;

                if (string.Equals(store, "Postgres", StringComparison.OrdinalIgnoreCase))
                {
                    // Розширений варіант: спільний стан для кількох екземплярів API.
                    var connectionString = configuration.GetConnectionString("SecureLab")!;
                    var logger = httpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                        .CreateLogger("SecureLab.RateLimit");
                    return RateLimitPartition.Get(key, partition =>
                        new SharedFixedWindowRateLimiter(partition, permitLimit, window, connectionString, logger));
                }

                return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = permitLimit,
                    Window = window,
                    QueueLimit = 0,
                    AutoReplenishment = true
                });
            }));
    }

    public static void MapLab06Hardening(this WebApplication app)
    {
        // Видача request token лише автентифікованому користувачу (токен прив'язаний до його identity).
        // Cookie-частина — у Set-Cookie (HttpOnly, SameSite=Strict), request token — у JSON для JS.
        app.MapGet(CsrfTokenRoute, (IAntiforgery antiforgery, HttpContext httpContext) =>
            {
                var tokens = antiforgery.GetAndStoreTokens(httpContext);
                return Results.Ok(new CsrfTokenResponse(tokens.RequestToken!));
            })
            .RequireAuthorization()
            .Produces<CsrfTokenResponse>()
            .ProducesProblem(StatusCodes.Status401Unauthorized);

        // F-03: невідомий маршрут під /api — 404 Problem Details, а не SPA-сторінка 200 text/html.
        app.MapFallback("/api/{**path}", () => Results.Problem(
            title: "API route not found.", statusCode: StatusCodes.Status404NotFound));
    }
}

public sealed record CsrfTokenResponse(string Token);
