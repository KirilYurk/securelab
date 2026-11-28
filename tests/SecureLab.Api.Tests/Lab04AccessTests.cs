using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SecureLab.Api.Data;
using SecureLab.Api.Data.Entities;

namespace SecureLab.Api.Tests;

// ЛР 04. Очікування — з docs/access-matrix.md (політика 404 для того, кому ресурс не видимий).
// Seed: Alice — …0001 (Triaged), …0003 (New), …0005 (New); Bob — …0002 (InProgress), …0004 (New).

internal static class Lab04
{
    public static Guid Incident(int n) => Guid.Parse($"20000000-0000-0000-0000-{n:000000000000}");
    public static readonly Guid BobComment = Guid.Parse("30000000-0000-0000-0000-000000000002");
    public static readonly Guid InternalComment = Guid.Parse("30000000-0000-0000-0000-000000000003");

    public static object NewIncidentBody(string title) => new
    {
        title, description = "Інцидент для перевірки авторизації.", severity = "Low",
        occurredAtUtc = DateTimeOffset.UtcNow.AddMinutes(-10)
    };

    public static async Task<Guid> CreateAsync(HttpClient client, string title)
    {
        using var response = await client.PostAsJsonAsync("/api/incidents", NewIncidentBody(title));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return document.RootElement.GetProperty("id").GetGuid();
    }

    public static async Task<Incident> LoadAsync(IServiceProvider services, Guid id)
    {
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecureLabDbContext>();
        return await db.Incidents.AsNoTracking().SingleAsync(item => item.Id == id);
    }

    public static async Task DeleteByTitleAsync(IServiceProvider services, params string[] titles)
    {
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SecureLabDbContext>();
        await db.Incidents.Where(item => titles.Contains(item.Title)).ExecuteDeleteAsync();
    }

    public static void IsNotFoundProblem(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    public static async Task<JsonObject> ProblemWithoutTraceAsync(HttpResponseMessage response)
    {
        var node = JsonNode.Parse(await response.Content.ReadAsStringAsync())!.AsObject();
        node.Remove("traceId");
        node.Remove("requestId");
        return node;
    }
}

public sealed class Lab04ReadTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    [Theory]
    [InlineData("GET", "/api/incidents")]
    [InlineData("GET", "/api/incidents/20000000-0000-0000-0000-000000000001")]
    [InlineData("GET", "/api/incidents/search?q=USB")]
    [InlineData("GET", "/api/incidents/severity-summary")]
    [InlineData("GET", "/api/incident-comments/30000000-0000-0000-0000-000000000001")]
    [InlineData("PUT", "/api/incidents/20000000-0000-0000-0000-000000000001")]
    [InlineData("DELETE", "/api/incidents/20000000-0000-0000-0000-000000000003")]
    [InlineData("POST", "/api/incidents/20000000-0000-0000-0000-000000000003/triage")]
    public async Task A01_Anonymous_GetsChallenge401_NotRedirect(string method, string path)
    {
        using var anonymous = factory.CreateBrowserLikeClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (method is "PUT" or "POST")
            request.Content = JsonContent.Create(new { title = "x", description = "y", note = "z" });

        using var response = await anonymous.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task A02_OwnerReadsOwnDetails_Returns200WithoutInternalComment()
    {
        var alice = await factory.SessionAsync("alice");

        var details = await alice.GetFromJsonAsync<JsonElement>($"/api/incidents/{DbSeeder.AliceIncidentId}");

        Assert.Equal(DbSeeder.AliceIncidentId, details.GetProperty("id").GetGuid());
        Assert.Equal("Аліса Коваль", details.GetProperty("ownerDisplayName").GetString());
        var commentIds = details.GetProperty("comments").EnumerateArray().Select(c => c.GetProperty("id").GetGuid()).ToArray();
        Assert.Contains(Guid.Parse("30000000-0000-0000-0000-000000000001"), commentIds);
        Assert.DoesNotContain(Lab04.InternalComment, commentIds);
    }

    [Fact]
    public async Task A03_ReporterReadsForeignDetails_Returns404WithoutForeignData()
    {
        var alice = await factory.SessionAsync("alice");

        using var response = await alice.GetAsync($"/api/incidents/{DbSeeder.BobIncidentId}");
        var json = await response.Content.ReadAsStringAsync();

        Lab04.IsNotFoundProblem(response);
        Assert.DoesNotContain("Невідома спроба входу", json, StringComparison.Ordinal);
        Assert.DoesNotContain("Боб", json, StringComparison.Ordinal);
        Assert.DoesNotContain(DbSeeder.BobIncidentId.ToString(), json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task A03R_AnalystReadsAliceDetails_Returns200IncludingInternalComment()
    {
        var morgan = await factory.SessionAsync("morgan");

        var details = await morgan.GetFromJsonAsync<JsonElement>($"/api/incidents/{DbSeeder.AliceIncidentId}");

        Assert.Equal("Аліса Коваль", details.GetProperty("ownerDisplayName").GetString());
        Assert.Contains(details.GetProperty("comments").EnumerateArray(),
            c => c.GetProperty("id").GetGuid() == Lab04.InternalComment);
    }

    [Fact]
    public async Task Administrator_HasNoUnpublishedRights_ForeignDetailsReturn404()
    {
        var admin = await factory.SessionAsync("admin");

        using var response = await admin.GetAsync($"/api/incidents/{DbSeeder.AliceIncidentId}");

        Lab04.IsNotFoundProblem(response);
    }

    [Fact]
    public async Task A10_ForeignAndUnknownId_GiveIdenticalResponse()
    {
        var alice = await factory.SessionAsync("alice");

        using var foreign = await alice.GetAsync($"/api/incidents/{DbSeeder.BobIncidentId}");
        using var unknown = await alice.GetAsync($"/api/incidents/{Guid.NewGuid()}");

        Assert.Equal(unknown.StatusCode, foreign.StatusCode);
        Assert.Equal(unknown.Content.Headers.ContentType?.ToString(), foreign.Content.Headers.ContentType?.ToString());
        Assert.True(JsonNode.DeepEquals(await Lab04.ProblemWithoutTraceAsync(unknown), await Lab04.ProblemWithoutTraceAsync(foreign)));
    }

    [Fact]
    public async Task A05_ReporterList_ContainsOnlyOwnIncidents()
    {
        var alice = await factory.SessionAsync("alice");

        var list = await alice.GetFromJsonAsync<JsonElement>("/api/incidents");
        var ids = list.EnumerateArray().Select(item => item.GetProperty("id").GetGuid()).ToArray();

        Assert.DoesNotContain(Lab04.Incident(2), ids);
        Assert.DoesNotContain(Lab04.Incident(4), ids);
        Assert.Contains(Lab04.Incident(1), ids);
        Assert.Contains(Lab04.Incident(3), ids);
        Assert.Contains(Lab04.Incident(5), ids);
    }

    [Fact]
    public async Task A11_SearchAndSeveritySummary_AreScopedToVisibleIncidents()
    {
        var alice = await factory.SessionAsync("alice");
        var bob = await factory.SessionAsync("bob");

        var aliceSearch = await alice.GetFromJsonAsync<JsonElement>("/api/incidents/search?q=" + Uri.EscapeDataString("O'Brien"));
        var bobSearch = await bob.GetFromJsonAsync<JsonElement>("/api/incidents/search?q=" + Uri.EscapeDataString("O'Brien"));
        Assert.Equal(0, aliceSearch.GetArrayLength());
        Assert.Equal([Lab04.Incident(4)], bobSearch.EnumerateArray().Select(item => item.GetProperty("id").GetGuid()));

        // Усі навчальні записи «навчальн…» видно лише власнику (Alice — 3 і 5).
        var aliceAll = await alice.GetFromJsonAsync<JsonElement>("/api/incidents/search?q=" + Uri.EscapeDataString("навчальн"));
        Assert.All(aliceAll.EnumerateArray(), item => Assert.NotEqual(Lab04.Incident(4), item.GetProperty("id").GetGuid()));

        var summary = await alice.GetFromJsonAsync<JsonElement>("/api/incidents/severity-summary");
        Assert.Equal([2, 1, 0, 0], summary.EnumerateArray().Select(item => item.GetProperty("count").GetInt32()));
    }

    [Fact]
    public async Task A12_ChildComment_ForeignOrInternal_Returns404_AnalystCanRead()
    {
        var alice = await factory.SessionAsync("alice");
        var morgan = await factory.SessionAsync("morgan");

        using var foreignComment = await alice.GetAsync($"/api/incident-comments/{Lab04.BobComment}");
        Lab04.IsNotFoundProblem(foreignComment);
        Assert.DoesNotContain("журналу автентифікації", await foreignComment.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // Internal-коментар на власному інциденті Alice: Reporter його не бачить.
        using var internalAsReporter = await alice.GetAsync($"/api/incident-comments/{Lab04.InternalComment}");
        Lab04.IsNotFoundProblem(internalAsReporter);

        using var ownPublic = await alice.GetAsync("/api/incident-comments/30000000-0000-0000-0000-000000000001");
        Assert.Equal(HttpStatusCode.OK, ownPublic.StatusCode);

        using var internalAsAnalyst = await morgan.GetAsync($"/api/incident-comments/{Lab04.InternalComment}");
        Assert.Equal(HttpStatusCode.OK, internalAsAnalyst.StatusCode);
    }
}

public sealed class Lab04MutationTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    [Fact]
    public async Task A02_OwnerUpdatesOwnContent_OnlyTitleAndDescriptionChange()
    {
        var alice = await factory.SessionAsync("alice");
        var title = $"A02u-{Guid.NewGuid():N}";
        var newTitle = title + "-edited";
        try
        {
            var id = await Lab04.CreateAsync(alice, title);
            using var response = await alice.PutAsJsonAsync($"/api/incidents/{id}",
                new { title = newTitle, description = "Оновлений опис." });

            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            var after = await Lab04.LoadAsync(factory.Services, id);
            Assert.Equal(newTitle, after.Title);
            Assert.Equal("Оновлений опис.", after.Description);
            Assert.Equal(DbSeeder.AliceId, after.OwnerUserId);
            Assert.Equal(IncidentStatus.New, after.Status);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title, newTitle);
        }
    }

    [Fact]
    public async Task A08a_ForgedOwnerStatusSeverityInUpdate_AreIgnored()
    {
        var alice = await factory.SessionAsync("alice");
        var title = $"A08-{Guid.NewGuid():N}";
        try
        {
            var id = await Lab04.CreateAsync(alice, title);
            var before = await Lab04.LoadAsync(factory.Services, id);

            using var response = await alice.PutAsJsonAsync($"/api/incidents/{id}", new
            {
                title, description = "Зміна вмісту з підробленими полями.",
                status = "Closed", severity = "Critical", ownerUserId = DbSeeder.BobId, id = Guid.NewGuid()
            });

            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            var after = await Lab04.LoadAsync(factory.Services, id);
            Assert.Equal("Зміна вмісту з підробленими полями.", after.Description);
            Assert.Equal(before.OwnerUserId, after.OwnerUserId);
            Assert.Equal(before.Status, after.Status);
            Assert.Equal(before.Severity, after.Severity);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title);
        }
    }

    [Fact]
    public async Task A04_ReporterUpdatesOrDeletesForeignIncident_Returns404_AndBobStateUnchanged()
    {
        var alice = await factory.SessionAsync("alice");
        var bob = await factory.SessionAsync("bob");
        var beforeJson = await bob.GetStringAsync($"/api/incidents/{DbSeeder.BobIncidentId}");

        using var update = await alice.PutAsJsonAsync($"/api/incidents/{DbSeeder.BobIncidentId}",
            new { title = "Changed by Alice", description = "Спроба змінити чужий інцидент." });
        using var delete = await alice.DeleteAsync($"/api/incidents/{DbSeeder.BobIncidentId}");

        Lab04.IsNotFoundProblem(update);
        Lab04.IsNotFoundProblem(delete);
        var afterJson = await bob.GetStringAsync($"/api/incidents/{DbSeeder.BobIncidentId}");
        Assert.Equal(beforeJson, afterJson);
    }

    [Fact]
    public async Task AnalystUpdatesForeignIncident_Returns403_AndStateUnchanged()
    {
        var morgan = await factory.SessionAsync("morgan");
        var before = await Lab04.LoadAsync(factory.Services, DbSeeder.AliceIncidentId);

        using var response = await morgan.PutAsJsonAsync($"/api/incidents/{DbSeeder.AliceIncidentId}",
            new { title = "Changed by Morgan", description = "Analyst не має права update." });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var after = await Lab04.LoadAsync(factory.Services, DbSeeder.AliceIncidentId);
        Assert.Equal(before.Title, after.Title);
        Assert.Equal(before.UpdatedAtUtc, after.UpdatedAtUtc);
    }

    [Fact]
    public async Task Delete_OwnNewIncident_Succeeds_ButOwnTriagedIncident_Returns403()
    {
        var alice = await factory.SessionAsync("alice");
        var title = $"Del-{Guid.NewGuid():N}";
        try
        {
            var id = await Lab04.CreateAsync(alice, title);
            using var deleted = await alice.DeleteAsync($"/api/incidents/{id}");
            Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
            using var gone = await alice.GetAsync($"/api/incidents/{id}");
            Lab04.IsNotFoundProblem(gone);

            // …0001 належить Alice, але вже Triaged: видалення заборонене (403, існування відоме).
            using var triaged = await alice.DeleteAsync($"/api/incidents/{DbSeeder.AliceIncidentId}");
            Assert.Equal(HttpStatusCode.Forbidden, triaged.StatusCode);
            Assert.Equal(IncidentStatus.Triaged, (await Lab04.LoadAsync(factory.Services, DbSeeder.AliceIncidentId)).Status);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title);
        }
    }
}

public sealed class Lab04TriageTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    [Fact]
    public async Task A06_ReporterTriagesOwnIncident_Returns403_AndStatusUnchanged()
    {
        var alice = await factory.SessionAsync("alice");
        var title = $"A06-{Guid.NewGuid():N}";
        try
        {
            var id = await Lab04.CreateAsync(alice, title);

            using var response = await alice.PostAsJsonAsync($"/api/incidents/{id}/triage", new { note = "Спроба Reporter." });

            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            Assert.Equal(IncidentStatus.New, (await Lab04.LoadAsync(factory.Services, id)).Status);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title);
        }
    }

    [Fact]
    public async Task A06_ReporterTriagesForeignIncident_Returns404_AndStatusUnchanged()
    {
        var alice = await factory.SessionAsync("alice");

        using var response = await alice.PostAsJsonAsync($"/api/incidents/{Lab04.Incident(4)}/triage", new { note = "x" });

        Lab04.IsNotFoundProblem(response);
        Assert.Equal(IncidentStatus.New, (await Lab04.LoadAsync(factory.Services, Lab04.Incident(4))).Status);
    }

    [Fact]
    public async Task AdministratorTriagesOwnIncident_Returns403()
    {
        var admin = await factory.SessionAsync("admin");
        var title = $"AdmT-{Guid.NewGuid():N}";
        try
        {
            var id = await Lab04.CreateAsync(admin, title);
            using var response = await admin.PostAsJsonAsync($"/api/incidents/{id}/triage", new { note = "x" });
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal(IncidentStatus.New, (await Lab04.LoadAsync(factory.Services, id)).Status);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title);
        }
    }

    [Fact]
    public async Task A07_AnalystTriagesNewIncident_OnlyNewToTriaged_AndRecordsHistory()
    {
        var alice = await factory.SessionAsync("alice");
        var morgan = await factory.SessionAsync("morgan");
        var title = $"A07-{Guid.NewGuid():N}";
        try
        {
            var id = await Lab04.CreateAsync(alice, title);

            using var triaged = await morgan.PostAsJsonAsync($"/api/incidents/{id}/triage", new { note = "Первинну оцінку завершено." });
            using var document = JsonDocument.Parse(await triaged.Content.ReadAsStringAsync());
            Assert.Equal(HttpStatusCode.OK, triaged.StatusCode);
            Assert.Equal("Triaged", document.RootElement.GetProperty("status").GetString());

            var after = await Lab04.LoadAsync(factory.Services, id);
            Assert.Equal(IncidentStatus.Triaged, after.Status);
            Assert.Equal(DbSeeder.AliceId, after.OwnerUserId);
            await using (var scope = factory.Services.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<SecureLabDbContext>();
                var history = await db.IncidentStatusHistory.AsNoTracking().SingleAsync(item => item.IncidentId == id);
                Assert.Equal(DbSeeder.MorganId, history.ChangedByUserId);
                Assert.Equal(IncidentStatus.New, history.OldStatus);
                Assert.Equal(IncidentStatus.Triaged, history.NewStatus);
            }

            // Лише один перехід: повторний тріаж уже Triaged — 409, статус той самий.
            using var again = await morgan.PostAsJsonAsync($"/api/incidents/{id}/triage", new { note = "Повтор." });
            Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
            Assert.Equal(IncidentStatus.Triaged, (await Lab04.LoadAsync(factory.Services, id)).Status);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(factory.Services, title);
        }
    }
}

public sealed class Lab04AuditTests(SecureLabApiFactory factory) : IClassFixture<SecureLabApiFactory>
{
    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Messages { get; } = new();
        public ILogger CreateLogger(string categoryName) => new CapturingLogger(Messages);
        public void Dispose() { }

        private sealed class CapturingLogger(ConcurrentQueue<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter) => messages.Enqueue(formatter(state, exception));
        }
    }

    [Fact]
    public async Task A09_DeniedTriage_WritesSafeAuditEvent_WithResponseTraceId()
    {
        var capture = new CapturingLoggerProvider();
        using var host = factory.WithWebHostBuilder(builder =>
            builder.ConfigureLogging(logging => logging.AddProvider(capture)));
        using var alice = host.CreateBrowserLikeClient();
        using (var login = await alice.PostAsJsonAsync("/api/auth/login", new { userName = "alice", password = TestAuth.SeedPassword }))
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        await alice.UseAntiforgeryTokenAsync(); // ЛР 06: токен для create/triage
        var title = $"A09-{Guid.NewGuid():N}";
        try
        {
            var id = await Lab04.CreateAsync(alice, title);

            using var denied = await alice.PostAsJsonAsync($"/api/incidents/{id}/triage", new { note = "Спроба Reporter." });
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
            using var problem = JsonDocument.Parse(await denied.Content.ReadAsStringAsync());
            var traceId = problem.RootElement.GetProperty("traceId").GetString();
            Assert.False(string.IsNullOrEmpty(traceId));

            var audit = Assert.Single(capture.Messages, message => message.StartsWith("authorization.denied", StringComparison.Ordinal));
            Assert.Contains($"subject={DbSeeder.AliceId}", audit, StringComparison.Ordinal);
            Assert.Contains("action=incident.triage", audit, StringComparison.Ordinal);
            Assert.Contains($"resource={id}", audit, StringComparison.Ordinal);
            Assert.Contains("result=forbidden", audit, StringComparison.Ordinal);
            Assert.Contains($"traceId={traceId}", audit, StringComparison.Ordinal);
            Assert.DoesNotContain(TestAuth.SeedPassword, audit, StringComparison.Ordinal);
            Assert.DoesNotContain("Спроба Reporter", audit, StringComparison.Ordinal);
            Assert.DoesNotContain("AspNetCore.Identity", audit, StringComparison.Ordinal);
        }
        finally
        {
            await Lab04.DeleteByTitleAsync(host.Services, title);
        }
    }
}
