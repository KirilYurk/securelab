using System.Diagnostics;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using SecureLab.Api.Application.Incidents;
using SecureLab.Api.Data;
using SecureLab.Api.Data.Entities;
using SecureLab.Api.Presentation.Contracts;
using SecureLab.Api.Security;

namespace SecureLab.Api.Presentation.Endpoints;

public static class IncidentEndpoints
{
    private const string AuditCategory = "SecureLab.Authorization";
    private const int TitleMaxLength = 160;
    private const int DescriptionMaxLength = 4000;
    private const int NoteMaxLength = 1000;

    public static IEndpointRouteBuilder MapIncidentEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // ЛР 04: уся група — лише для автентифікованих (анонім → 401 challenge).
        var group = endpoints.MapGroup("/api/incidents")
            .WithTags("Incidents")
            .RequireAuthorization();

        group.MapGet("/", GetListAsync)
            .WithName("GetIncidents")
            .Produces<IReadOnlyList<IncidentListItemResponse>>()
            .ProducesValidationProblem();

        group.MapGet("/{id:guid}", GetDetailsAsync)
            .WithName("GetIncidentDetails")
            .Produces<IncidentDetailsResponse>()
            .ProducesProblem(StatusCodes.Status404NotFound);

        group.MapPut("/{id:guid}", UpdateAsync)
            .WithName("UpdateIncident")
            // ЛР 06: cookie-мутація — лише з валідним antiforgery-токеном (той самий фільтр на всьому периметрі).
            .AddEndpointFilter<AntiforgeryFilter>()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesValidationProblem()
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        group.MapDelete("/{id:guid}", DeleteAsync)
            .WithName("DeleteIncident")
            // ЛР 06: cookie-мутація — лише з валідним antiforgery-токеном (той самий фільтр на всьому периметрі).
            .AddEndpointFilter<AntiforgeryFilter>()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound);

        group.MapPost("/{id:guid}/triage", TriageAsync)
            .WithName("TriageIncident")
            // ЛР 06: cookie-мутація — лише з валідним antiforgery-токеном (той самий фільтр на всьому периметрі).
            .AddEndpointFilter<AntiforgeryFilter>()
            .Produces<IncidentStatusChangedResponse>()
            .ProducesValidationProblem()
            .ProducesProblem(StatusCodes.Status403Forbidden)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict);

        group.MapGet("/severity-summary", GetSeveritySummaryAsync)
            .WithName("GetIncidentSeveritySummary")
            .Produces<IReadOnlyList<IncidentSeveritySummaryResponse>>()
            .ProducesValidationProblem();

        // Child-ресурс: окремий маршрут, захищений так само.
        endpoints.MapGet("/api/incident-comments/{id:guid}", GetCommentAsync)
            .WithTags("Incidents")
            .WithName("GetIncidentComment")
            .RequireAuthorization()
            .Produces<IncidentCommentResponse>()
            .ProducesProblem(StatusCodes.Status404NotFound);

        return endpoints;
    }

    // Політика 404: чужий інцидент і неіснуючий id дають ту саму відповідь (A-10).
    private static IResult IncidentNotFound() =>
        Results.Problem(title: "Інцидент не знайдено", statusCode: StatusCodes.Status404NotFound);

    // Спершу Read (інакше 404, існування не розкривається), потім сама дія (інакше 403 + audit).
    private static async Task<IResult?> AuthorizeAsync(
        HttpContext httpContext,
        IAuthorizationService authorization,
        ILoggerFactory loggerFactory,
        Incident? incident,
        Microsoft.AspNetCore.Authorization.Infrastructure.OperationAuthorizationRequirement operation)
    {
        if (incident is null
            || !(await authorization.AuthorizeAsync(httpContext.User, incident, IncidentOperations.Read)).Succeeded)
        {
            return IncidentNotFound();
        }

        if (operation != IncidentOperations.Read
            && !(await authorization.AuthorizeAsync(httpContext.User, incident, operation)).Succeeded)
        {
            AuthorizationAudit.Denied(loggerFactory.CreateLogger(AuditCategory), httpContext, operation.Name, incident.Id);
            return Results.Forbid();
        }

        return null;
    }

    private static async Task<IResult> GetListAsync(
        string? status,
        HttpContext httpContext,
        IncidentQueries queries,
        CancellationToken cancellationToken)
    {
        if (!TryParseStatus(status, out var parsedStatus, out var validationProblem))
        {
            return validationProblem;
        }

        if (!IncidentAccessScope.TryCreate(httpContext.User, out var scope))
            return Results.Challenge();

        return Results.Ok(await queries.GetListAsync(parsedStatus, scope, cancellationToken));
    }

    private static async Task<IResult> GetDetailsAsync(
        Guid id,
        HttpContext httpContext,
        IncidentQueries queries,
        IAuthorizationService authorization,
        ILoggerFactory loggerFactory,
        CancellationToken cancellationToken)
    {
        if (!IncidentAccessScope.TryCreate(httpContext.User, out var scope))
            return Results.Challenge();

        var incident = await queries.FindForAuthorizationAsync(id, cancellationToken);
        var denied = await AuthorizeAsync(httpContext, authorization, loggerFactory, incident, IncidentOperations.Read);
        if (denied is not null)
            return denied;

        var details = await queries.GetDetailsAsync(id, scope.IsAnalyst, cancellationToken);
        return details is null ? IncidentNotFound() : Results.Ok(details);
    }

    private static async Task<IResult> UpdateAsync(
        Guid id,
        UpdateIncidentRequest request,
        HttpContext httpContext,
        SecureLabDbContext db,
        IAuthorizationService authorization,
        ILoggerFactory loggerFactory,
        CancellationToken cancellationToken)
    {
        // Відстежувана сутність (без AsNoTracking): рішення → зміна дозволених полів → SaveChanges.
        var incident = await db.Incidents.SingleOrDefaultAsync(item => item.Id == id, cancellationToken);
        var denied = await AuthorizeAsync(httpContext, authorization, loggerFactory, incident, IncidentOperations.Update);
        if (denied is not null)
            return denied;

        var errors = new Dictionary<string, string[]>();
        if (string.IsNullOrWhiteSpace(request.Title))
            errors["title"] = ["Назва обов'язкова."];
        else if (request.Title.Length > TitleMaxLength)
            errors["title"] = [$"Назва не може бути довшою за {TitleMaxLength} символів."];
        if (string.IsNullOrWhiteSpace(request.Description))
            errors["description"] = ["Опис обов'язковий."];
        else if (request.Description.Length > DescriptionMaxLength)
            errors["description"] = [$"Опис не може бути довшим за {DescriptionMaxLength} символів."];
        if (errors.Count > 0)
            return Results.ValidationProblem(errors);

        var title = request.Title!.Trim();
        // Той самий інваріант, що й під час створення (ЛР 02): немає двох активних з однаковою назвою.
        var duplicate = await db.Incidents.AnyAsync(
            item => item.Id != id && item.Title == title
                && (item.Status == IncidentStatus.New || item.Status == IncidentStatus.Triaged
                    || item.Status == IncidentStatus.InProgress || item.Status == IncidentStatus.Resolved),
            cancellationToken);
        if (duplicate)
        {
            return Results.Problem(
                statusCode: StatusCodes.Status409Conflict,
                title: "Інцидент уже зареєстровано",
                detail: "Активний інцидент з такою самою назвою вже існує.");
        }

        incident!.Title = title;
        incident.Description = request.Description!.Trim();
        incident.UpdatedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(cancellationToken);
        return Results.NoContent();
    }

    private static async Task<IResult> DeleteAsync(
        Guid id,
        HttpContext httpContext,
        SecureLabDbContext db,
        IAuthorizationService authorization,
        ILoggerFactory loggerFactory,
        CancellationToken cancellationToken)
    {
        var incident = await db.Incidents.SingleOrDefaultAsync(item => item.Id == id, cancellationToken);
        var denied = await AuthorizeAsync(httpContext, authorization, loggerFactory, incident, IncidentOperations.Delete);
        if (denied is not null)
            return denied;

        db.Incidents.Remove(incident!);
        await db.SaveChangesAsync(cancellationToken);
        return Results.NoContent();
    }

    private static async Task<IResult> TriageAsync(
        Guid id,
        ChangeIncidentStatusRequest? request,
        HttpContext httpContext,
        SecureLabDbContext db,
        IAuthorizationService authorization,
        ILoggerFactory loggerFactory,
        CancellationToken cancellationToken)
    {
        var incident = await db.Incidents.SingleOrDefaultAsync(item => item.Id == id, cancellationToken);
        var denied = await AuthorizeAsync(httpContext, authorization, loggerFactory, incident, IncidentOperations.Triage);
        if (denied is not null)
            return denied;

        var note = request?.Note?.Trim();
        if (note is { Length: > NoteMaxLength })
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["note"] = [$"Пояснення не може бути довшим за {NoteMaxLength} символів."]
            });
        }

        // Analyst має право лише на один перехід: New → Triaged. Інший поточний стан — конфлікт.
        if (incident!.Status != IncidentStatus.New)
        {
            return Results.Problem(
                statusCode: StatusCodes.Status409Conflict,
                title: "Перехід неможливий",
                detail: "Тріаж дозволений лише для інциденту в статусі New.");
        }

        IncidentAccessScope.TryCreate(httpContext.User, out var scope);
        var now = DateTimeOffset.UtcNow;
        incident.Status = IncidentStatus.Triaged;
        incident.UpdatedAtUtc = now;
        db.IncidentStatusHistory.Add(new IncidentStatusHistory
        {
            Id = Guid.NewGuid(),
            IncidentId = incident.Id,
            ChangedByUserId = scope.UserId,
            OldStatus = IncidentStatus.New,
            NewStatus = IncidentStatus.Triaged,
            Note = string.IsNullOrEmpty(note) ? "Тріаж виконано." : note,
            CreatedAtUtc = now
        });
        await db.SaveChangesAsync(cancellationToken);
        return Results.Ok(new IncidentStatusChangedResponse(incident.Id, incident.Status.ToString()));
    }

    private static async Task<IResult> GetCommentAsync(
        Guid id,
        HttpContext httpContext,
        IncidentQueries queries,
        IAuthorizationService authorization,
        ILoggerFactory loggerFactory,
        CancellationToken cancellationToken)
    {
        if (!IncidentAccessScope.TryCreate(httpContext.User, out var scope))
            return Results.Challenge();

        var comment = await queries.FindCommentWithParentAsync(id, cancellationToken);
        // Рішення щодо parent incident; internal-коментар — лише для Analyst.
        var denied = await AuthorizeAsync(httpContext, authorization, loggerFactory, comment?.Incident, IncidentOperations.Read);
        if (denied is not null || comment is null || (comment.IsInternal && !scope.IsAnalyst))
            return IncidentNotFound();

        return Results.Ok(new IncidentCommentResponse(
            comment.Id, comment.Author.DisplayName, comment.Text, comment.CreatedAtUtc));
    }

    private static async Task<IResult> GetSeveritySummaryAsync(
        string? status,
        IncidentQueries queries,
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        if (!TryParseStatus(status, out var parsedStatus, out var validationProblem))
        {
            return validationProblem;
        }

        if (!IncidentAccessScope.TryCreate(httpContext.User, out var scope))
            return Results.Challenge();

        var traceId = Activity.Current?.Id ?? httpContext.TraceIdentifier;
        return Results.Ok(await queries.GetSeveritySummaryAsync(parsedStatus, scope, traceId, cancellationToken));
    }

    private static bool TryParseStatus(
        string? status,
        out IncidentStatus? parsedStatus,
        out IResult validationProblem)
    {
        parsedStatus = null;
        validationProblem = Results.Empty;
        if (status is null)
        {
            return true;
        }

        if (!Enum.TryParse<IncidentStatus>(status, ignoreCase: true, out var candidate)
            || !Enum.IsDefined(candidate))
        {
            validationProblem = Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["status"] = ["Допустимі значення: New, Triaged, InProgress, Resolved, Closed."]
            });
            return false;
        }

        parsedStatus = candidate;
        return true;
    }
}
