using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace SecureLab.Api.Tests;

// ЛР 05: статичні запобіжники безпечного рендеру й API-контракт збереження «як є».
// Реальна поведінка DOM перевіряється тестом tests/browser/description-dom.js у браузері.
public sealed class Lab05BrowserSecurityTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    private const string Marker =
        "<img src=x onerror=\"document.querySelector('#lab05-marker-target').setAttribute('data-lab05-marker','executed')\">";

    [Theory]
    [InlineData("/browser-lab.js")]
    [InlineData("/app.js")]
    [InlineData("/auth-lab.js")]
    [InlineData("/csrf.js")]
    public async Task ClientScripts_UseNoHtmlParsingSinks(string path)
    {
        using var client = factory.CreateBrowserLikeClient();
        var script = await client.GetStringAsync(path);

        foreach (var sink in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function" })
            Assert.DoesNotContain(sink, script, StringComparison.Ordinal);
        // csrf.js (ЛР 06) нічого не рендерить — для нього лише перевірка відсутності небезпечних sink-ів.
        if (path != "/csrf.js")
            Assert.True(script.Contains("textContent", StringComparison.Ordinal)
                || script.Contains("createTextNode", StringComparison.Ordinal));
    }

    [Fact]
    public async Task MarkerDescription_IsStoredAndReturnedUnchanged()
    {
        var alice = await factory.SessionAsync("alice");
        var title = $"Lab05-{Guid.NewGuid():N}";
        try
        {
            using var created = await alice.PostAsJsonAsync("/api/incidents", new
            {
                title, description = Marker, severity = "Low", occurredAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5)
            });
            Assert.Equal(HttpStatusCode.Created, created.StatusCode);
            var details = await alice.GetFromJsonAsync<JsonElement>(created.Headers.Location);

            // Захист — на sink у браузері, а не перекодування/фільтрація на вході.
            Assert.Equal(Marker, details.GetProperty("description").GetString());
            Assert.Equal("application/json", (await alice.GetAsync(created.Headers.Location)).Content.Headers.ContentType?.MediaType);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title);
        }
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/browser-lab.html")]
    [InlineData("/auth-lab.html")]
    [InlineData("/api/incidents")]
    public async Task Responses_CarryEnforcedCspAndHardeningHeaders(string path)
    {
        using var client = factory.CreateBrowserLikeClient();
        using var response = await client.GetAsync(path);

        var csp = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
        Assert.Equal("default-src 'self'; frame-ancestors 'none'", csp);
        Assert.False(response.Headers.Contains("Content-Security-Policy-Report-Only"));
        Assert.DoesNotContain("unsafe-inline", csp, StringComparison.Ordinal);
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
    }

    [Fact]
    public async Task Cors_AllowsOnlyExactDevelopmentProbeOrigin()
    {
        using var client = factory.CreateBrowserLikeClient();

        using var allowed = new HttpRequestMessage(HttpMethod.Get, "/health");
        allowed.Headers.Add("Origin", "http://localhost:4173");
        using var allowedResponse = await client.SendAsync(allowed);
        Assert.Equal("http://localhost:4173", Assert.Single(allowedResponse.Headers.GetValues("Access-Control-Allow-Origin")));
        Assert.Equal("true", Assert.Single(allowedResponse.Headers.GetValues("Access-Control-Allow-Credentials")));

        using var other = new HttpRequestMessage(HttpMethod.Get, "/health");
        other.Headers.Add("Origin", "http://localhost:4174");
        using var otherResponse = await client.SendAsync(other);
        Assert.Equal(HttpStatusCode.OK, otherResponse.StatusCode);
        Assert.DoesNotContain(otherResponse.Headers, header => header.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));

        using var preflight = new HttpRequestMessage(HttpMethod.Options, "/health");
        preflight.Headers.Add("Origin", "http://localhost:4173");
        preflight.Headers.Add("Access-Control-Request-Method", "GET");
        preflight.Headers.Add("Access-Control-Request-Headers", "x-lab-cors-probe");
        using var preflightResponse = await client.SendAsync(preflight);
        Assert.Equal(HttpStatusCode.NoContent, preflightResponse.StatusCode);
        Assert.Equal("GET", Assert.Single(preflightResponse.Headers.GetValues("Access-Control-Allow-Methods")));
        Assert.Equal("X-Lab-Cors-Probe", Assert.Single(preflightResponse.Headers.GetValues("Access-Control-Allow-Headers")));
    }

    [Fact]
    public async Task SeededCommentMarker_IsReturnedAsPlainJsonString()
    {
        var alice = await factory.SessionAsync("alice");

        var details = await alice.GetFromJsonAsync<JsonElement>($"/api/incidents/{SecureLab.Api.Data.DbSeeder.AliceIncidentId}");

        Assert.Contains(details.GetProperty("comments").EnumerateArray(),
            comment => comment.GetProperty("text").GetString() == Marker);
    }
}
