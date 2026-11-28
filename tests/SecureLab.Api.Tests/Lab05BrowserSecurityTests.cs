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
    public async Task ClientScripts_UseNoHtmlParsingSinks(string path)
    {
        using var client = factory.CreateBrowserLikeClient();
        var script = await client.GetStringAsync(path);

        foreach (var sink in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function" })
            Assert.DoesNotContain(sink, script, StringComparison.Ordinal);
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

    [Fact]
    public async Task SeededCommentMarker_IsReturnedAsPlainJsonString()
    {
        var alice = await factory.SessionAsync("alice");

        var details = await alice.GetFromJsonAsync<JsonElement>($"/api/incidents/{SecureLab.Api.Data.DbSeeder.AliceIncidentId}");

        Assert.Contains(details.GetProperty("comments").EnumerateArray(),
            comment => comment.GetProperty("text").GetString() == Marker);
    }
}
