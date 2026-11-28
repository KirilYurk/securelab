using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SecureLab.Api.Data;

namespace SecureLab.Api.Tests;

// ЛР 03. Класи розділені навмисно: кожен клас має власний test host, а отже власний
// лічильник rate limit для login (у TestServer усі клієнти мають однаковий ключ partition).

internal static class AuthAssert
{
    public static readonly string[] SensitiveNames =
        ["password", "confirmPassword", "passwordHash", "securityStamp", "concurrencyStamp", "cookie", "token", "email"];

    public static void HasNoSensitiveFields(JsonElement element)
    {
        var names = element.EnumerateObject().Select(property => property.Name).ToArray();
        foreach (var sensitive in SensitiveNames)
            Assert.DoesNotContain(names, name => string.Equals(name, sensitive, StringComparison.OrdinalIgnoreCase));
    }

    public static void IsChallenge401(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Empty(response.Headers.WwwAuthenticate);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    public static async Task DeleteIncidentsByTitleAsync(SecureLabApiFactory factory, string title)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecureLabDbContext>();
        await db.Incidents.Where(item => item.Title == title).ExecuteDeleteAsync();
    }

    public static async Task DeleteUserAsync(SecureLabApiFactory factory, string userName)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecureLabDbContext>();
        var normalized = userName.ToUpperInvariant();
        await db.Users.Where(user => user.NormalizedUserName == normalized).ExecuteDeleteAsync();
    }
}

public sealed class Lab03RegistrationTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    [Fact]
    public async Task AuthLabScript_KeepsSessionOnlyInHttpOnlyCookie()
    {
        using var client = factory.CreateBrowserLikeClient();
        var script = await client.GetStringAsync("/auth-lab.js");

        foreach (var forbidden in new[] { "innerHTML", "localStorage", "sessionStorage", "dataset", "console.", "Bearer", "document.cookie" })
            Assert.DoesNotContain(forbidden, script, StringComparison.Ordinal);
        Assert.Contains("textContent", script, StringComparison.Ordinal);
    }

    private object Body(string userName, string? email = null, string displayName = "Тестовий користувач", string? password = null) => new
    {
        userName,
        email = email ?? userName + "@example.test",
        displayName,
        password = password ?? TestAuth.NewPassword()
    };

    [Fact]
    public async Task T01_ValidRegistration_Returns201WithSafeBodyAndNoSession()
    {
        var userName = TestAuth.NewUserName();
        using var client = factory.CreateBrowserLikeClient();
        try
        {
            using var response = await client.PostAsJsonAsync("/api/auth/register",
                Body("  " + userName + " ", displayName: "  Нова Користувачка  "));
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            var root = document.RootElement;

            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            Assert.Equal("/api/me", response.Headers.Location?.OriginalString);
            Assert.Equal(["id", "userName", "displayName"], root.EnumerateObject().Select(property => property.Name));
            AuthAssert.HasNoSensitiveFields(root);
            Assert.Equal(userName, root.GetProperty("userName").GetString());
            Assert.Equal("Нова Користувачка", root.GetProperty("displayName").GetString());
            Assert.False(response.Headers.Contains("Set-Cookie"));

            // Реєстрація не виконує вхід.
            using var me = await client.GetAsync("/api/me");
            AuthAssert.IsChallenge401(me);
        }
        finally
        {
            await AuthAssert.DeleteUserAsync(factory, userName);
        }
    }

    [Fact]
    public async Task T01_ExtraRoleOrIdInBody_AreIgnored()
    {
        var userName = TestAuth.NewUserName();
        var forcedId = Guid.Parse("99999999-0000-0000-0000-000000000001");
        using var client = factory.CreateBrowserLikeClient();
        try
        {
            using var response = await client.PostAsJsonAsync("/api/auth/register", new
            {
                id = forcedId, role = "Administrator", userName,
                email = userName + "@example.test", displayName = "Спроба ролі", password = TestAuth.NewPassword()
            });
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            Assert.NotEqual(forcedId, document.RootElement.GetProperty("id").GetGuid());
            await using var scope = factory.Services.CreateAsyncScope();
            var users = scope.ServiceProvider
                .GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<SecureLab.Api.Data.Entities.ApplicationUser>>();
            var user = await users.FindByNameAsync(userName);
            Assert.NotNull(user);
            Assert.Equal([DbSeeder.ReporterRole], await users.GetRolesAsync(user));
        }
        finally
        {
            await AuthAssert.DeleteUserAsync(factory, userName);
        }
    }

    [Fact]
    public async Task T02_MissingFields_Returns400WithAllKeys()
    {
        using var client = factory.CreateBrowserLikeClient();
        using var response = await client.PostAsJsonAsync("/api/auth/register",
            new { userName = " ", email = "", displayName = "   ", password = "" });
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(["displayName", "email", "password", "userName"],
            document.RootElement.GetProperty("errors").EnumerateObject().Select(property => property.Name).Order());
    }

    [Theory]
    [InlineData("short1!A")]       // < 10
    [InlineData("nouppercase1!")]  // без великої
    [InlineData("NOLOWERCASE1!")]  // без малої
    [InlineData("NoDigitsHere!")]  // без цифри
    [InlineData("NoSpecial123")]   // без спецсимволу
    public async Task T02_WeakPassword_Returns400WithPasswordKeyOnly(string password)
    {
        var userName = TestAuth.NewUserName();
        using var client = factory.CreateBrowserLikeClient();
        try
        {
            using var response = await client.PostAsJsonAsync("/api/auth/register", Body(userName, password: password));
            var json = await response.Content.ReadAsStringAsync();
            using var document = JsonDocument.Parse(json);

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal(["password"], document.RootElement.GetProperty("errors").EnumerateObject().Select(property => property.Name));
            Assert.DoesNotContain(password, json, StringComparison.Ordinal);
        }
        finally
        {
            await AuthAssert.DeleteUserAsync(factory, userName);
        }
    }

    [Fact]
    public async Task T02_DisplayName121_Returns400_And120IsAccepted()
    {
        var accepted = TestAuth.NewUserName();
        var rejected = TestAuth.NewUserName();
        using var client = factory.CreateBrowserLikeClient();
        try
        {
            using var tooLong = await client.PostAsJsonAsync("/api/auth/register", Body(rejected, displayName: new string('я', 121)));
            using var document = JsonDocument.Parse(await tooLong.Content.ReadAsStringAsync());
            Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);
            Assert.True(document.RootElement.GetProperty("errors").TryGetProperty("displayName", out _));

            using var boundary = await client.PostAsJsonAsync("/api/auth/register", Body(accepted, displayName: new string('я', 120)));
            Assert.Equal(HttpStatusCode.Created, boundary.StatusCode);
        }
        finally
        {
            await AuthAssert.DeleteUserAsync(factory, accepted);
            await AuthAssert.DeleteUserAsync(factory, rejected);
        }
    }

    [Fact]
    public async Task T02_DuplicateUserNameOrEmail_Returns409WithIdenticalSafeBody()
    {
        var first = TestAuth.NewUserName();
        var second = TestAuth.NewUserName();
        using var client = factory.CreateBrowserLikeClient();
        try
        {
            using var created = await client.PostAsJsonAsync("/api/auth/register", Body(first));
            Assert.Equal(HttpStatusCode.Created, created.StatusCode);

            // Той самий userName в іншому регістрі (Identity нормалізує) і інший email.
            using var sameName = await client.PostAsJsonAsync("/api/auth/register",
                Body(first.ToUpperInvariant(), email: second + "@example.test"));
            // Інший userName, але той самий email.
            using var sameEmail = await client.PostAsJsonAsync("/api/auth/register",
                Body(second, email: first + "@example.test"));

            foreach (var response in new[] { sameName, sameEmail })
            {
                Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
                Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            }

            using var a = JsonDocument.Parse(await sameName.Content.ReadAsStringAsync());
            using var b = JsonDocument.Parse(await sameEmail.Content.ReadAsStringAsync());
            foreach (var name in new[] { "type", "title", "status", "detail" })
                Assert.Equal(a.RootElement.GetProperty(name).ToString(), b.RootElement.GetProperty(name).ToString());
            Assert.False(a.RootElement.TryGetProperty("errors", out _));
        }
        finally
        {
            await AuthAssert.DeleteUserAsync(factory, first);
            await AuthAssert.DeleteUserAsync(factory, second);
        }
    }
}

public sealed class Lab03SessionTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    [Theory]
    [InlineData("POST", "/api/incidents")]
    [InlineData("GET", "/api/me")]
    [InlineData("POST", "/api/auth/logout")]
    public async Task A01_AnonymousRequestToProtectedEndpoint_Returns401Challenge(string method, string path)
    {
        using var anonymous = factory.CreateBrowserLikeClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (method == "POST")
            request.Content = JsonContent.Create(new
            {
                title = "Anonymous", description = "Анонімна спроба.", severity = "Low",
                occurredAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5)
            });

        using var response = await anonymous.SendAsync(request);

        AuthAssert.IsChallenge401(response);
    }

    [Fact]
    public async Task A02_LoginThenMe_ReturnsVerifiedUserSafeFields()
    {
        var alice = await factory.SessionAsync("alice");

        using var response = await alice.GetAsync("/api/me");
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var root = document.RootElement;

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["id", "userName", "displayName", "roles"], root.EnumerateObject().Select(property => property.Name));
        Assert.Equal(DbSeeder.AliceId, root.GetProperty("id").GetGuid());
        Assert.Equal("alice", root.GetProperty("userName").GetString());
        Assert.Equal("Аліса Коваль", root.GetProperty("displayName").GetString());
        Assert.Equal([DbSeeder.ReporterRole], root.GetProperty("roles").EnumerateArray().Select(role => role.GetString()));
        AuthAssert.HasNoSensitiveFields(root);
    }

    [Fact]
    public async Task A03_ForgedDemoHeader_DoesNotChangePrincipal()
    {
        var alice = await factory.SessionAsync("alice");
        using var forged = new HttpRequestMessage(HttpMethod.Get, "/api/me");
        forged.Headers.Add("X-Demo-UserId", DbSeeder.BobId.ToString());

        using var withCookie = await alice.SendAsync(forged);
        using var document = JsonDocument.Parse(await withCookie.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, withCookie.StatusCode);
        Assert.Equal(DbSeeder.AliceId, document.RootElement.GetProperty("id").GetGuid());

        using var anonymous = factory.CreateBrowserLikeClient();
        using var headerOnly = new HttpRequestMessage(HttpMethod.Get, "/api/me");
        headerOnly.Headers.Add("X-Demo-UserId", DbSeeder.BobId.ToString());
        using var withoutCookie = await anonymous.SendAsync(headerOnly);
        AuthAssert.IsChallenge401(withoutCookie);
    }

    [Fact]
    public async Task A07_UnknownUserAndWrongPassword_AreIndistinguishable()
    {
        using var client = factory.CreateBrowserLikeClient();

        using var unknown = await client.PostAsJsonAsync("/api/auth/login",
            new { userName = TestAuth.NewUserName(), password = "Wrong-Password-1!" });
        using var wrong = await client.PostAsJsonAsync("/api/auth/login",
            new { userName = "alice", password = "Wrong-Password-1!" });

        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Equal(unknown.StatusCode, wrong.StatusCode);
        Assert.Equal(unknown.Content.Headers.ContentType?.MediaType, wrong.Content.Headers.ContentType?.MediaType);
        Assert.False(unknown.Headers.Contains("Set-Cookie"));
        Assert.False(wrong.Headers.Contains("Set-Cookie"));

        using var a = JsonDocument.Parse(await unknown.Content.ReadAsStringAsync());
        using var b = JsonDocument.Parse(await wrong.Content.ReadAsStringAsync());
        foreach (var name in new[] { "type", "title", "status", "detail" })
        {
            Assert.Equal(a.RootElement.TryGetProperty(name, out var left), b.RootElement.TryGetProperty(name, out var right));
            Assert.Equal(left.ToString(), right.ToString());
        }
    }

    [Fact]
    public async Task CookieFlags_OverHttps_AreHttpOnlySecureSameSiteLax()
    {
        using var client = factory.CreateBrowserLikeClient(handleCookies: false);
        using var response = await client.PostAsJsonAsync("/api/auth/login",
            new { userName = "alice", password = TestAuth.SeedPassword });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var cookies = response.Headers.GetValues("Set-Cookie")
            .Where(value => value.StartsWith(".AspNetCore.Identity.Application=", StringComparison.Ordinal))
            .ToArray();
        var cookie = Assert.Single(cookies);
        var attributes = cookie.Split(';').Skip(1).Select(part => part.Trim().ToLowerInvariant()).ToArray();
        Assert.Contains("httponly", attributes);
        Assert.Contains("secure", attributes);
        Assert.Contains("samesite=lax", attributes);
        Assert.DoesNotContain(attributes, attribute => attribute.StartsWith("expires=", StringComparison.Ordinal));
    }
}

public sealed class Lab03OwnershipTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    // Bob, а не Alice: стартовий код жорстко ставив AliceId, тож тест від імені Alice
    // не відрізнив би константу від principal.
    private static object Body(string title, Guid? ownerUserId = null) => ownerUserId is null
        ? new
        {
            title, description = "Інцидент для перевірки власника.", severity = "Low",
            occurredAtUtc = DateTimeOffset.UtcNow.AddMinutes(-10)
        }
        : new
        {
            title, description = "Інцидент для перевірки власника.", severity = "Low",
            occurredAtUtc = DateTimeOffset.UtcNow.AddMinutes(-10), ownerUserId
        };

    private async Task<Guid> OwnerInDatabaseAsync(Guid incidentId)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecureLabDbContext>();
        return await db.Incidents.AsNoTracking()
            .Where(item => item.Id == incidentId).Select(item => item.OwnerUserId).SingleAsync();
    }

    [Fact]
    public async Task A04_CreateAsBobWithoutOwner_OwnerIsBob()
    {
        var title = $"A04-{Guid.NewGuid():N}";
        var bob = await factory.SessionAsync("bob");
        try
        {
            using var response = await bob.PostAsJsonAsync("/api/incidents", Body(title));
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            Assert.Equal(DbSeeder.BobId, await OwnerInDatabaseAsync(document.RootElement.GetProperty("id").GetGuid()));
        }
        finally
        {
            await AuthAssert.DeleteIncidentsByTitleAsync(factory, title);
        }
    }

    [Fact]
    public async Task A05_CreateAsBobWithForgedAliceOwner_OwnerIsStillBob()
    {
        var title = $"A05-{Guid.NewGuid():N}";
        var bob = await factory.SessionAsync("bob");
        try
        {
            using var response = await bob.PostAsJsonAsync("/api/incidents", Body(title, DbSeeder.AliceId));
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            var id = document.RootElement.GetProperty("id").GetGuid();

            Assert.Equal(DbSeeder.BobId, await OwnerInDatabaseAsync(id));
            var details = await bob.GetFromJsonAsync<JsonElement>($"/api/incidents/{id}");
            Assert.Equal("Боб Мельник", details.GetProperty("ownerDisplayName").GetString());
        }
        finally
        {
            await AuthAssert.DeleteIncidentsByTitleAsync(factory, title);
        }
    }
}

public sealed class Lab03LogoutTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    [Fact]
    public async Task A06_LogoutThenProtectedRequest_Returns401OnSameClient()
    {
        using var client = factory.CreateBrowserLikeClient();
        var (userName, password) = await client.RegisterAsync();
        try
        {
            using var login = await client.PostAsJsonAsync("/api/auth/login", new { userName, password });
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
            using var before = await client.GetAsync("/api/me");
            Assert.Equal(HttpStatusCode.OK, before.StatusCode);

            // ЛР 06: logout — cookie-мутація, потрібен antiforgery-токен цього користувача.
            await client.UseAntiforgeryTokenAsync();
            using var logout = await client.PostAsync("/api/auth/logout", null);
            Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
            var cleared = logout.Headers.GetValues("Set-Cookie")
                .Where(value => value.StartsWith(".AspNetCore.Identity.Application=;", StringComparison.Ordinal));
            Assert.Contains(cleared, value => value.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase));

            using var after = await client.GetAsync("/api/me");
            AuthAssert.IsChallenge401(after);
        }
        finally
        {
            await AuthAssert.DeleteUserAsync(factory, userName);
        }
    }

    // Відмінно, поглиблення 1: копія cookie, зроблена до logout, після logout недійсна.
    [Fact]
    public async Task StolenCookieCopiedBeforeLogout_IsRejectedAfterLogout()
    {
        using var registrar = factory.CreateBrowserLikeClient();
        var (userName, password) = await registrar.RegisterAsync();
        try
        {
            using var manual = factory.CreateBrowserLikeClient(handleCookies: false);
            using var login = await manual.PostAsJsonAsync("/api/auth/login", new { userName, password });
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
            var authCookie = login.Headers.GetValues("Set-Cookie")
                .Single(value => value.StartsWith(".AspNetCore.Identity.Application=", StringComparison.Ordinal))
                .Split(';')[0];

            async Task<HttpResponseMessage> MeWithCopiedCookieAsync()
            {
                var request = new HttpRequestMessage(HttpMethod.Get, "/api/me");
                request.Headers.Add("Cookie", authCookie);
                return await manual.SendAsync(request);
            }

            using (var before = await MeWithCopiedCookieAsync())
                Assert.Equal(HttpStatusCode.OK, before.StatusCode);

            // ЛР 06: легітимний logout власника — з antiforgery-токеном (cookie-частина + header).
            string antiforgeryCookie;
            string requestToken;
            using (var tokenRequest = new HttpRequestMessage(HttpMethod.Get, TestAuth.CsrfTokenRoute))
            {
                tokenRequest.Headers.Add("Cookie", authCookie);
                using var tokenResponse = await manual.SendAsync(tokenRequest);
                tokenResponse.EnsureSuccessStatusCode();
                antiforgeryCookie = tokenResponse.Headers.GetValues("Set-Cookie")
                    .Single(value => value.StartsWith(".SecureLab.Antiforgery=", StringComparison.Ordinal)).Split(';')[0];
                using var json = System.Text.Json.JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
                requestToken = json.RootElement.GetProperty("token").GetString()!;
            }

            using (var logoutRequest = new HttpRequestMessage(HttpMethod.Post, "/api/auth/logout"))
            {
                logoutRequest.Headers.Add("Cookie", authCookie + "; " + antiforgeryCookie);
                logoutRequest.Headers.Add(TestAuth.CsrfHeaderName, requestToken);
                using var logout = await manual.SendAsync(logoutRequest);
                Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
            }

            using var replay = await MeWithCopiedCookieAsync();
            AuthAssert.IsChallenge401(replay);
        }
        finally
        {
            await AuthAssert.DeleteUserAsync(factory, userName);
        }
    }
}

public sealed class Lab03RateLimitTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(2);

    [Fact]
    public async Task Login_IsRateLimitedWith429_AndRecoversAfterWindow()
    {
        // Ізольований host з короткими межами, щоб тест не чекав 60 с; механізм той самий.
        using var isolated = factory.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Auth:LoginRateLimit:PermitLimit"] = "3",
                ["Auth:LoginRateLimit:WindowSeconds"] = Window.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture)
            })));
        using var client = isolated.CreateBrowserLikeClient();
        var wrong = new { userName = "alice", password = "Wrong-Password-1!" };

        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var allowed = await client.PostAsJsonAsync("/api/auth/login", wrong);
            Assert.Equal(HttpStatusCode.Unauthorized, allowed.StatusCode);
        }

        // Понад ліміт: 429 і для правильного пароля, і для неіснуючого імені — відповідь однакова.
        using var blockedCorrect = await client.PostAsJsonAsync("/api/auth/login",
            new { userName = "alice", password = TestAuth.SeedPassword });
        using var blockedUnknown = await client.PostAsJsonAsync("/api/auth/login",
            new { userName = TestAuth.NewUserName(), password = "Wrong-Password-1!" });
        foreach (var blocked in new[] { blockedCorrect, blockedUnknown })
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);
            Assert.Equal("application/problem+json", blocked.Content.Headers.ContentType?.MediaType);
            Assert.False(blocked.Headers.Contains("Set-Cookie"));
        }

        await Task.Delay(Window + TimeSpan.FromMilliseconds(700));

        using var recovered = await client.PostAsJsonAsync("/api/auth/login",
            new { userName = "alice", password = TestAuth.SeedPassword });
        Assert.Equal(HttpStatusCode.NoContent, recovered.StatusCode);
    }
}
