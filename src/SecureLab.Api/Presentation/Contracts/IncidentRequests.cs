namespace SecureLab.Api.Presentation.Contracts;

// ЛР 04. Update змінює лише вміст. Severity, Status, OwnerUserId, Id, ролі й часові мітки
// навмисно відсутні: зайві поля JSON ігноруються (A-08a), тож через update неможливо
// ні змінити статус (вертикальна ескалація), ні перепризначити власника.
public sealed record UpdateIncidentRequest(string? Title, string? Description);

// Тріаж: клієнт передає лише пояснення. Цільовий статус (Triaged) визначає сервер.
public sealed record ChangeIncidentStatusRequest(string? Note);

public sealed record IncidentStatusChangedResponse(Guid Id, string Status);
