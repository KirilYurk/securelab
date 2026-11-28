using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using SecureLab.Api.Data;
using SecureLab.Api.Data.Entities;

namespace SecureLab.Api.Application.Incidents;

// ЛР 04: операції над конкретним інцидентом для resource-based авторизації.
public static class IncidentOperations
{
    public static readonly OperationAuthorizationRequirement Read = new() { Name = "incident.read" };
    public static readonly OperationAuthorizationRequirement Update = new() { Name = "incident.update" };
    public static readonly OperationAuthorizationRequirement Delete = new() { Name = "incident.delete" };
    public static readonly OperationAuthorizationRequirement Triage = new() { Name = "incident.triage" };
}

// Хто питає — лише з verified principal: id із claim NameIdentifier, роль із claims cookie.
public readonly record struct IncidentAccessScope(Guid UserId, bool IsAnalyst)
{
    public static bool TryCreate(ClaimsPrincipal principal, out IncidentAccessScope scope)
    {
        scope = default;
        if (!Guid.TryParse(principal.FindFirstValue(ClaimTypes.NameIdentifier), out var userId))
            return false;
        scope = new IncidentAccessScope(userId, principal.IsInRole(DbSeeder.AnalystRole));
        return true;
    }
}

// Єдине місце рішень «чи можна цьому суб'єкту цю дію над цим інцидентом» (матриця docs/access-matrix.md).
// Administrator навмисно не має окремої гілки: додаткових прав для нього не опубліковано.
public sealed class IncidentAuthorizationHandler
    : AuthorizationHandler<OperationAuthorizationRequirement, Incident>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        OperationAuthorizationRequirement requirement,
        Incident incident)
    {
        if (!IncidentAccessScope.TryCreate(context.User, out var scope))
            return Task.CompletedTask;

        var isOwner = incident.OwnerUserId == scope.UserId;
        var allowed = requirement.Name switch
        {
            // Читати: власник або Analyst (для аналізу інциденту).
            "incident.read" => isOwner || scope.IsAnalyst,
            // Змінювати вміст: лише власник і лише поки інцидент не закрито.
            "incident.update" => isOwner && incident.Status != IncidentStatus.Closed,
            // Видаляти: лише власник і лише ще не взятий у роботу (New).
            "incident.delete" => isOwner && incident.Status == IncidentStatus.New,
            // Тріаж: лише Analyst; допустимість переходу (New → Triaged) перевіряє endpoint (409).
            "incident.triage" => scope.IsAnalyst,
            _ => false
        };

        if (allowed)
            context.Succeed(requirement);
        return Task.CompletedTask;
    }
}

// Безпечна audit-подія відмови. Лише ідентифікатори, дія, результат, час і trace id —
// без cookie, пароля, токена, тіла запиту чи stack trace.
public static class AuthorizationAudit
{
    public static void Denied(ILogger logger, HttpContext httpContext, string action, Guid resourceId)
    {
        var subject = httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "anonymous";
        logger.LogWarning(
            "authorization.denied subject={SubjectId} action={Action} resource={ResourceId} result={Result} occurredAtUtc={OccurredAtUtc:O} traceId={TraceId}",
            subject, action, resourceId, "forbidden", DateTimeOffset.UtcNow,
            Activity.Current?.Id ?? httpContext.TraceIdentifier);
    }
}
