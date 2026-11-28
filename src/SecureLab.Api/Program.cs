using SecureLab.Api.Scaffolding;
using Microsoft.EntityFrameworkCore;
using Scalar.AspNetCore;
using SecureLab.Api.Application.Incidents;
using SecureLab.Api.Data;
using SecureLab.Api.Presentation.Endpoints;
using SecureLab.Api.Security;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    WebRootPath = "Client"
});
builder.Services.AddOpenApi();
builder.Services.AddProblemDetails();

var connectionString = builder.Configuration.GetConnectionString("SecureLab")
    ?? throw new InvalidOperationException(
        "Connection string 'SecureLab' не налаштовано.");

builder.Services.AddDbContext<SecureLabDbContext>(options =>
    options.UseNpgsql(connectionString));
builder.Services.AddScoped<IncidentQueries>();
// ЛР 04: resource-based авторизація інцидентів (без реєстрації — відмова для всіх).
builder.Services.AddScoped<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, IncidentAuthorizationHandler>();

builder.AddLab03Identity();
// ЛР 06: antiforgery, rate limit пошуку (+ спільне сховище лічильників), маршрут токена.
builder.AddLab06Hardening();

// ЛР 05: CORS лише для локального навчального probe і лише в Development.
// Один точний origin (без "/", без AllowAnyOrigin/AnyMethod/AnyHeader, без віддзеркалення Origin);
// AllowCredentials — щоб показати, що cookie-запит з дозволеного origin браузер віддає JavaScript.
// CORS не є авторизацією: /api/incidents і далі вимагає входу (401 без cookie).
if (builder.Environment.IsDevelopment())
{
    builder.Services.AddCors(options =>
    {
        options.AddPolicy("Lab05BrowserProbe", policy =>
        {
            policy.WithOrigins("http://localhost:4173")
                  .WithMethods("GET")
                  .WithHeaders("X-Lab-Cors-Probe")
                  .AllowCredentials();
        });
    });
}

var app = builder.Build();

var resetRequested = args.Contains("--reset-database", StringComparer.Ordinal);
await DatabaseBootstrap.InitializeAsync(app.Services, app.Configuration, app.Environment, resetRequested);

if (resetRequested)
{
    return;
}

app.UseExceptionHandler();
app.UseStatusCodePages();

// ЛР 05: CSP — лише ресурси з власного origin, сторінки не вбудовуються у frame.
// Клієнтські сторінки не мають inline-скриптів/стилів, тож unsafe-inline не потрібен.
// Етап 1 (коміт report-only) показав відсутність порушень на сторінках потоку; тепер — enforcement.
var csp = "default-src 'self'; frame-ancestors 'none'";

app.Use(async (context, next) =>
{
    // ЛР 06 (F-04): заголовки ставляться в OnStarting — безпосередньо перед відправкою відповіді.
    // Раніше UseExceptionHandler очищав заголовки, і контрольована 500 йшла без nosniff/CSP/Referrer-Policy.
    context.Response.OnStarting(() =>
    {
        context.Response.Headers.XContentTypeOptions = "nosniff";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";

        // Виняток лише для Scalar (сторонній UI довідки API) і лише в Development — залишковий ризик.
        var isDevelopmentApiReference =
            app.Environment.IsDevelopment()
            && context.Request.Path.StartsWithSegments("/scalar");

        if (!isDevelopmentApiReference)
        {
            context.Response.Headers["Content-Security-Policy"] = csp;
        }

        return Task.CompletedTask;
    });

    await next(context);
});

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.UseRouting();
if (app.Environment.IsDevelopment())
{
    app.UseCors("Lab05BrowserProbe");
}

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.UseDefaultFiles();
// ЛР 06: клієнтські скрипти й сторінки завжди ревалідуються (ETag → 304), тож виправлення
// в JS (напр. antiforgery-помічник) доходять до браузера одразу, а не після евристичного кешу.
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = context => context.Context.Response.Headers.CacheControl = "no-cache"
});

app.MapGet("/health", async (SecureLabDbContext dbContext, CancellationToken cancellationToken) =>
    await dbContext.Database.CanConnectAsync(cancellationToken)
        ? Results.Ok(new { status = "ready" })
        : Results.Problem(
            title: "База даних недоступна",
            statusCode: StatusCodes.Status503ServiceUnavailable))
    .WithName("GetHealth")
    .Produces(StatusCodes.Status200OK)
    .ProducesProblem(StatusCodes.Status503ServiceUnavailable);

app.MapIncidentEndpoints();
app.MapLab03Identity();
app.MapLab02Endpoints();
app.MapLab06Hardening();
app.MapFallbackToFile("index.html");

app.Run();

public partial class Program;
