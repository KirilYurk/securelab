using Microsoft.EntityFrameworkCore;
using SecureLab.Api.Data;
using SecureLab.Api.Data.Entities;
using SecureLab.Api.Presentation.Contracts;

namespace SecureLab.Api.Application.Incidents;

public sealed class IncidentQueries(SecureLabDbContext dbContext, ILogger<IncidentQueries> logger)
{
    // ЛР 04: видимість колекцій — у тому самому WHERE, що й решта фільтрів (query scoping).
    // Reporter/Administrator бачать лише власні інциденти, Analyst — усі.
    public static IQueryable<Incident> Visible(IQueryable<Incident> incidents, IncidentAccessScope scope) =>
        incidents.Where(incident => scope.IsAnalyst || incident.OwnerUserId == scope.UserId);

    public async Task<IReadOnlyList<IncidentListItemResponse>> GetListAsync(
        IncidentStatus? status,
        IncidentAccessScope scope,
        CancellationToken cancellationToken)
    {
        logger.LogInformation("Loading incidents with status filter {Status}", status);

        var query = Visible(dbContext.Incidents.AsNoTracking(), scope);
        if (status is not null)
        {
            query = query.Where(incident => incident.Status == status);
        }

        return await query
            .OrderByDescending(incident => incident.CreatedAtUtc)
            .Select(incident => new IncidentListItemResponse(
                incident.Id,
                incident.Title,
                incident.Severity.ToString(),
                incident.Status.ToString(),
                incident.OccurredAtUtc,
                incident.CreatedAtUtc))
            .ToListAsync(cancellationToken);
    }

    // Сутність для рішення авторизації (власник лишається на сервері, у DTO не потрапляє).
    public Task<Incident?> FindForAuthorizationAsync(Guid id, CancellationToken cancellationToken) =>
        dbContext.Incidents.AsNoTracking().SingleOrDefaultAsync(incident => incident.Id == id, cancellationToken);

    // Проєкція викликається лише ПІСЛЯ дозволу Read. Internal-коментарі — лише для Analyst.
    public Task<IncidentDetailsResponse?> GetDetailsAsync(
        Guid id,
        bool includeInternalComments,
        CancellationToken cancellationToken)
    {
        logger.LogInformation("Loading incident {IncidentId}", id);

        return dbContext.Incidents
            .AsNoTracking()
            .Where(incident => incident.Id == id)
            .Select(incident => new IncidentDetailsResponse(
                incident.Id,
                incident.Title,
                incident.Description,
                incident.Severity.ToString(),
                incident.Status.ToString(),
                incident.OccurredAtUtc,
                incident.CreatedAtUtc,
                incident.Owner.DisplayName,
                incident.Comments
                    .Where(comment => includeInternalComments || !comment.IsInternal)
                    .OrderBy(comment => comment.CreatedAtUtc)
                    .Select(comment => new IncidentCommentResponse(
                        comment.Id,
                        comment.Author.DisplayName,
                        comment.Text,
                        comment.CreatedAtUtc))
                    .ToList()))
            .SingleOrDefaultAsync(cancellationToken);
    }

    // Child-ресурс: коментар завжди разом із parent incident — рішення приймається щодо parent.
    public Task<IncidentComment?> FindCommentWithParentAsync(Guid commentId, CancellationToken cancellationToken) =>
        dbContext.IncidentComments
            .AsNoTracking()
            .Include(comment => comment.Incident)
            .Include(comment => comment.Author)
            .SingleOrDefaultAsync(comment => comment.Id == commentId, cancellationToken);

    /// <summary>
    /// Підсумок кількості інцидентів за severity.
    /// Політика нульових груп: повертаються всі значення IncidentSeverity (відсутні — з Count = 0).
    /// Порядок: за зростанням критичності (порядок enum): Low, Medium, High, Critical.
    /// ЛР 04: рахуються лише інциденти, видимі суб'єкту (фільтр до GroupBy).
    /// </summary>
    public async Task<IReadOnlyList<IncidentSeveritySummaryResponse>> GetSeveritySummaryAsync(
        IncidentStatus? status,
        IncidentAccessScope scope,
        string traceId,
        CancellationToken cancellationToken)
    {
        var query = Visible(dbContext.Incidents.AsNoTracking(), scope);
        if (status is not null)
        {
            query = query.Where(incident => incident.Status == status);
        }

        var groups = await query
            .GroupBy(incident => incident.Severity)
            .Select(group => new { Severity = group.Key, Count = group.Count() })
            .ToListAsync(cancellationToken);

        var counts = groups.ToDictionary(group => group.Severity, group => group.Count);
        var summary = Enum.GetValues<IncidentSeverity>()
            .Select(severity => new IncidentSeveritySummaryResponse(
                severity.ToString(),
                counts.GetValueOrDefault(severity)))
            .ToList();

        logger.LogInformation(
            "Built severity summary with {GroupCount} non-empty groups for status filter {Status}, trace {TraceId}",
            groups.Count,
            status,
            traceId);

        return summary;
    }
}
