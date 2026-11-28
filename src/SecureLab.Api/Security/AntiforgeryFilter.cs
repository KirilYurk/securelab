using Microsoft.AspNetCore.Antiforgery;

namespace SecureLab.Api.Security;

// ЛР 06: явна перевірка antiforgery-токена на кожному cookie-mutation endpoint.
// UseAntiforgery() автоматично перевіряє лише form-data endpoint-и, але не JSON і не DELETE,
// тому фільтр підключається до кожного POST/PUT/DELETE окремо (не до групи з GET).
public sealed class AntiforgeryFilter(IAntiforgery antiforgery) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        try
        {
            await antiforgery.ValidateRequestAsync(context.HttpContext);
        }
        catch (AntiforgeryValidationException)
        {
            // Єдиний контракт відмови для всього периметра; стан ресурсу не змінюється (next не викликається).
            return Results.Problem(
                title: "Antiforgery token is missing or invalid.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        return await next(context);
    }
}
