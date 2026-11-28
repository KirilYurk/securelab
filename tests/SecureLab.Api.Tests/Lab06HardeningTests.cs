using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SecureLab.Api.Data;
using SecureLab.Api.Data.Entities;

namespace SecureLab.Api.Tests;

// ЛР 06. Класи розділено: кожен має власний test host (і власні in-memory лічильники rate limit).

internal static class Lab06
{
    public const string AntiforgeryTitle = "Antiforgery token is missing or invalid.";

    public static async Task<HttpClient> FreshLoginAsync(WebApplicationFactory<Program> host, string userName, string password)
    {
        var client = host.CreateBrowserLikeClient();
        using var login = await client.PostAsJsonAsync("/api/auth/login", new { userName, password });
        Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        return client;
    }

    public static async Task AssertAntiforgeryRejectionAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(AntiforgeryTitle, document.RootElement.GetProperty("title").GetString());
        Assert.False(document.RootElement.TryGetProperty("errors", out _));
    }

    public static WebApplicationFactory<Program> WithSettings(this WebApplicationFactory<Program> factory,
        IDictionary<string, string?> settings, string? environment = null) =>
        factory.WithWebHostBuilder(builder =>
        {
            if (environment is not null) builder.UseEnvironment(environment);
            foreach (var (key, value) in settings) builder.UseSetting(key, value);
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(settings));
        });
}

public sealed class Lab06CsrfTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    // REG-CSRF-01 (автоматичний, повний ланцюг): Analyst змінює Incident.Status (triage).
    [Fact]
    public async Task RegCsrf01_TriageWithoutToken_Rejected_StateUnchanged_ThenTokenAllowsChange()
    {
        var alice = await factory.SessionAsync("alice");
        var title = $"CSRF-{Guid.NewGuid():N}";
        try
        {
            var id = await Lab04.CreateAsync(alice, title);
            using var morgan = await Lab06.FreshLoginAsync(factory, "morgan", TestAuth.SeedPassword);

            // Негативний шлях: та сама автентифікована cookie, але без antiforgery-токена.
            using var withoutToken = await morgan.PostAsJsonAsync($"/api/incidents/{id}/triage", new { note = "без токена" });
            await Lab06.AssertAntiforgeryRejectionAsync(withoutToken);
            Assert.Equal(IncidentStatus.New, (await Lab04.LoadAsync(factory.Services, id)).Status);

            // Задокументоване невалідне значення header — та сама відмова, стан той самий.
            using var forged = new HttpRequestMessage(HttpMethod.Post, $"/api/incidents/{id}/triage");
            forged.Headers.Add(TestAuth.CsrfHeaderName, "forged-token-value");
            forged.Content = JsonContent.Create(new { note = "підроблений токен" });
            using var withForgedToken = await morgan.SendAsync(forged);
            await Lab06.AssertAntiforgeryRejectionAsync(withForgedToken);
            Assert.Equal(IncidentStatus.New, (await Lab04.LoadAsync(factory.Services, id)).Status);

            // Позитивний шлях: токен тим самим клієнтом → дозволена зміна рівно New → Triaged.
            await morgan.UseAntiforgeryTokenAsync();
            using var withToken = await morgan.PostAsJsonAsync($"/api/incidents/{id}/triage", new { note = "з токеном" });
            Assert.Equal(HttpStatusCode.OK, withToken.StatusCode);
            var after = await Lab04.LoadAsync(factory.Services, id);
            Assert.Equal(IncidentStatus.Triaged, after.Status);
            Assert.Equal(DbSeeder.AliceId, after.OwnerUserId);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title);
        }
    }

    // Увесь периметр cookie-мутацій: без токена — однакова відмова 400, стан без змін.
    [Fact]
    public async Task EveryCookieMutation_WithoutToken_ReturnsSameRejection_AndStateUnchanged()
    {
        var aliceWithToken = await factory.SessionAsync("alice");
        var title = $"Perim-{Guid.NewGuid():N}";
        try
        {
            var id = await Lab04.CreateAsync(aliceWithToken, title);
            var before = await Lab04.LoadAsync(factory.Services, id);
            using var alice = await Lab06.FreshLoginAsync(factory, "alice", TestAuth.SeedPassword);

            using var create = await alice.PostAsJsonAsync("/api/incidents", Lab04.NewIncidentBody(title + "-2"));
            using var update = await alice.PutAsJsonAsync($"/api/incidents/{id}", new { title = title + "-x", description = "Зміна без токена." });
            using var delete = await alice.DeleteAsync($"/api/incidents/{id}");
            using var triage = await alice.PostAsJsonAsync($"/api/incidents/{id}/triage", new { note = "x" });
            using var logout = await alice.PostAsync("/api/auth/logout", null);

            foreach (var response in new[] { create, update, delete, triage, logout })
                await Lab06.AssertAntiforgeryRejectionAsync(response);

            var after = await Lab04.LoadAsync(factory.Services, id);
            Assert.Equal(before.Title, after.Title);
            Assert.Equal(before.Description, after.Description);
            Assert.Equal(before.Status, after.Status);
            Assert.Equal(before.UpdatedAtUtc, after.UpdatedAtUtc);
            Assert.Equal(0, await CountByTitleAsync(title + "-2"));
            using var stillLoggedIn = await alice.GetAsync("/api/me");
            Assert.Equal(HttpStatusCode.OK, stillLoggedIn.StatusCode);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title, title + "-2", title + "-x");
        }
    }

    [Fact]
    public async Task TokenRoute_RequiresLogin_AndIssuesStrictHttpOnlyCookieWithoutCaching()
    {
        using var anonymous = factory.CreateBrowserLikeClient();
        using var anonymousResponse = await anonymous.GetAsync(TestAuth.CsrfTokenRoute);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymousResponse.StatusCode);

        using var alice = await Lab06.FreshLoginAsync(factory, "alice", TestAuth.SeedPassword);
        var raw = factory.CreateBrowserLikeClient(handleCookies: false);
        using var response = await alice.GetAsync(TestAuth.CsrfTokenRoute);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.False(string.IsNullOrWhiteSpace(document.RootElement.GetProperty("token").GetString()));
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? "", StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("X-Frame-Options"));

        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"),
            value => value.StartsWith(".SecureLab.Antiforgery=", StringComparison.Ordinal));
        var attributes = cookie.Split(';').Skip(1).Select(part => part.Trim().ToLowerInvariant()).ToArray();
        Assert.Contains("httponly", attributes);
        Assert.Contains("samesite=strict", attributes);
        raw.Dispose();
    }

    [Fact]
    public async Task TokenOfAnotherUser_IsRejected()
    {
        var aliceSession = await factory.SessionAsync("alice");
        var aliceToken = aliceSession.DefaultRequestHeaders.GetValues(TestAuth.CsrfHeaderName).Single();
        var title = $"XUser-{Guid.NewGuid():N}";
        using var bob = await Lab06.FreshLoginAsync(factory, "bob", TestAuth.SeedPassword);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/incidents");
        request.Headers.Add(TestAuth.CsrfHeaderName, aliceToken);
        request.Content = JsonContent.Create(Lab04.NewIncidentBody(title));
        using var response = await bob.SendAsync(request);

        await Lab06.AssertAntiforgeryRejectionAsync(response);
        Assert.Equal(0, await CountByTitleAsync(title));
    }

    private async Task<int> CountByTitleAsync(string title)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecureLabDbContext>();
        return db.Incidents.Count(item => item.Title == title);
    }
}

public sealed class Lab06SearchRateLimitTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    [Fact]
    public async Task Search_IsLimitedPerUser_With429_SeparatePartitions_AndRecovery()
    {
        using var host = factory.WithSettings(new Dictionary<string, string?>
        {
            ["Auth:SearchRateLimit:PermitLimit"] = "3",
            ["Auth:SearchRateLimit:WindowSeconds"] = "2",
            ["Auth:SearchRateLimit:Store"] = "Memory"
        });
        using var alice = await Lab06.FreshLoginAsync(host, "alice", TestAuth.SeedPassword);
        using var bob = await Lab06.FreshLoginAsync(host, "bob", TestAuth.SeedPassword);

        for (var i = 0; i < 3; i++)
        {
            using var allowed = await alice.GetAsync("/api/incidents/search?q=USB");
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        }

        using var limited = await alice.GetAsync("/api/incidents/search?q=USB");
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal("application/problem+json", limited.Content.Headers.ContentType?.MediaType);

        // Інший partition (Bob) не заблоковано вичерпанням квоти Alice.
        using var otherUser = await bob.GetAsync("/api/incidents/search?q=O%27Brien");
        Assert.Equal(HttpStatusCode.OK, otherUser.StatusCode);

        // Інші маршрути не обмежені політикою пошуку.
        using var details = await alice.GetAsync($"/api/incidents/{DbSeeder.AliceIncidentId}");
        Assert.Equal(HttpStatusCode.OK, details.StatusCode);

        await Task.Delay(TimeSpan.FromSeconds(2.7));
        using var recovered = await alice.GetAsync("/api/incidents/search?q=USB");
        Assert.Equal(HttpStatusCode.OK, recovered.StatusCode);
    }
}

// Розширений варіант: спільний стан лічильника в PostgreSQL для двох екземплярів API.
public sealed class Lab06SharedRateLimitTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    [Fact]
    public async Task TwoApiInstances_ShareOneSearchQuota_ButPartitionsStayIsolated()
    {
        var settings = new Dictionary<string, string?>
        {
            ["Auth:SearchRateLimit:PermitLimit"] = "3",
            ["Auth:SearchRateLimit:WindowSeconds"] = "3",
            ["Auth:SearchRateLimit:Store"] = "Postgres"
        };
        using var instanceA = factory.WithSettings(settings);
        using var instanceB = factory.WithSettings(settings);

        // Унікальні користувачі на кожен прогін — лічильники попередніх запусків не впливають.
        using var registrar = instanceA.CreateBrowserLikeClient();
        var (userName, password) = await registrar.RegisterAsync();
        var (otherName, otherPassword) = await registrar.RegisterAsync();
        try
        {
            using var onA = await Lab06.FreshLoginAsync(instanceA, userName, password);
            using var onB = await Lab06.FreshLoginAsync(instanceB, userName, password);
            using var otherOnB = await Lab06.FreshLoginAsync(instanceB, otherName, otherPassword);

            // Вирівнювання на початок нового вікна, щоб усі запити потрапили в одне.
            var windowMs = 3000;
            await Task.Delay(windowMs - (int)(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() % windowMs) + 50);

            var statuses = new List<HttpStatusCode>();
            foreach (var client in new[] { onA, onA, onB, onB, onA })
            {
                using var response = await client.GetAsync("/api/incidents/search?q=USB");
                statuses.Add(response.StatusCode);
            }

            // Квота 3 на користувача СПІЛЬНА для обох екземплярів: 4-й і 5-й запити відхилено,
            // хоча кожен екземпляр окремо отримав лише 2–3 запити (in-memory пропустив би всі).
            Assert.Equal(
                [HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.TooManyRequests, HttpStatusCode.TooManyRequests],
                statuses);

            // Ізоляція partition: інший користувач на тому самому екземплярі — у межах квоти.
            using var other = await otherOnB.GetAsync("/api/incidents/search?q=USB");
            Assert.Equal(HttpStatusCode.OK, other.StatusCode);

            // Відновлення після вікна — на будь-якому екземплярі.
            await Task.Delay(windowMs + 200);
            using var recovered = await onB.GetAsync("/api/incidents/search?q=USB");
            Assert.Equal(HttpStatusCode.OK, recovered.StatusCode);
        }
        finally
        {
            await AuthAssert.DeleteUserAsync(factory, userName);
            await AuthAssert.DeleteUserAsync(factory, otherName);
        }
    }
}

public sealed class Lab06ProfileTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    private const string StudyConnection =
        "Host=127.0.0.1;Port=54329;Database=securelab;Username=securelab;Password=local-study-password;Include Error Detail=false";

    [Theory]
    [InlineData("GET", "/api/nonexistent")]
    [InlineData("POST", "/api/nonexistent")]
    [InlineData("GET", "/api/incidents/not-a-guid/extra")]
    public async Task UnknownApiRoute_Returns404ProblemDetails_NotSpaHtml(string method, string path)
    {
        using var client = factory.CreateBrowserLikeClient();
        using var response = await client.SendAsync(new HttpRequestMessage(new HttpMethod(method), path));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task UnknownPageOutsideApi_StillServesClient()
    {
        using var client = factory.CreateBrowserLikeClient();
        using var response = await client.GetAsync("/some/client/page");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Production_HidesDevSurfaces_KeepsContracts_AndSecureCookies()
    {
        using var production = factory.WithSettings(
            new Dictionary<string, string?> { ["ConnectionStrings:SecureLab"] = StudyConnection }, "Production");
        Assert.Equal("Production", production.Services.GetRequiredService<IHostEnvironment>().EnvironmentName);
        using var client = production.CreateBrowserLikeClient(handleCookies: false);

        using var openApi = await client.GetAsync("/openapi/v1.json");
        Assert.Equal(HttpStatusCode.NotFound, openApi.StatusCode);

        using var anonymous = await client.GetAsync("/api/incidents?status=Unknown");
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.Equal("default-src 'self'; frame-ancestors 'none'", anonymous.Headers.GetValues("Content-Security-Policy").Single());

        // CORS для навчального probe існує лише в Development.
        using var cors = new HttpRequestMessage(HttpMethod.Get, "/health");
        cors.Headers.Add("Origin", "http://localhost:4173");
        using var corsResponse = await client.SendAsync(cors);
        Assert.False(corsResponse.Headers.Contains("Access-Control-Allow-Origin"));

        using var login = await client.PostAsJsonAsync("/api/auth/login", new { userName = "alice", password = TestAuth.SeedPassword });
        Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        var authCookie = login.Headers.GetValues("Set-Cookie").Single(v => v.StartsWith(".AspNetCore.Identity.Application=", StringComparison.Ordinal));
        Assert.Contains("secure", authCookie.Split(';').Select(p => p.Trim().ToLowerInvariant()));
    }

    [Fact]
    public async Task UnexpectedError_InProduction_IsGeneric500WithTraceId_AndKeepsSecurityHeaders()
    {
        using var broken = factory.WithSettings(new Dictionary<string, string?>
        {
            ["ConnectionStrings:SecureLab"] =
                "Host=127.0.0.1;Port=54399;Database=securelab;Username=securelab;Password=unreachable-study-value;Include Error Detail=false;Timeout=3"
        }, "Production");
        using var client = broken.CreateBrowserLikeClient();

        using var response = await client.PostAsJsonAsync("/api/auth/login", new { userName = "alice", password = "NotARealPassword1!" });
        var json = await response.Content.ReadAsStringAsync();
        using var document = JsonDocument.Parse(json);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("An error occurred while processing your request.", document.RootElement.GetProperty("title").GetString());
        Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$", document.RootElement.GetProperty("traceId").GetString());
        foreach (var leak in new[] { "Npgsql", "Exception", "at SecureLab", "54399", "unreachable-study-value", "NotARealPassword1!" })
            Assert.DoesNotContain(leak, json, StringComparison.Ordinal);
        // F-04: захисні заголовки є й на помилковій відповіді.
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.Equal("default-src 'self'; frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
    }
}
