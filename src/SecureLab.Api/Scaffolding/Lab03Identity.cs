using System.Diagnostics;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Identity;
using SecureLab.Api.Data;
using SecureLab.Api.Data.Entities;
using SecureLab.Api.Security;

namespace SecureLab.Api.Scaffolding;

public static class Lab03Identity
{
    public const string LoginRateLimitPolicy = "login";
    private const string AuthLogCategory = "SecureLab.Auth";

    private const int UserNameMaxLength = 64;
    private const int EmailMaxLength = 256;
    private const int DisplayNameMaxLength = 120;
    private const int PasswordMaxLength = 128;

    public static void AddLab03Identity(this WebApplicationBuilder builder)
    {
        builder.Services.AddIdentity<ApplicationUser, IdentityRole<Guid>>(options =>
        {
            options.User.RequireUniqueEmail = true;
            options.Password.RequiredLength = 10;
        }).AddEntityFrameworkStores<SecureLabDbContext>().AddDefaultTokenProviders();
        builder.Services.AddAuthorization();
        builder.Services.ConfigureApplicationCookie(options =>
        {
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.SecurePolicy = builder.Environment.IsDevelopment()
                ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
            options.Events.OnRedirectToLogin = context =>
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return Task.CompletedTask;
            };
            options.Events.OnRedirectToAccessDenied = context =>
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return Task.CompletedTask;
            };
        });

        // ЛР 03 (Відмінно, поглиблення 1): security stamp перевіряється на кожному запиті.
        // Logout оновлює stamp, тож скопійована до виходу cookie одразу стає недійсною,
        // а не живе до 30 хв (типовий інтервал). Ціна — один запит до БД на автентифікований запит.
        builder.Services.Configure<SecurityStampValidatorOptions>(options =>
            options.ValidationInterval = TimeSpan.Zero);

        // ЛР 03 (Добре): rate limit для login. Ключ — IP-адреса з'єднання (без довіри до
        // X-Forwarded-For). Межі читаються з конфігурації; типово 5 спроб за 60 с.
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = (context, _) =>
            {
                var logger = context.HttpContext.RequestServices
                    .GetRequiredService<ILoggerFactory>().CreateLogger(AuthLogCategory);
                logger.LogWarning(
                    "Auth event {AuthEvent}: result {Result}, remote {RemoteIp}, trace {TraceId}",
                    "LoginRateLimited", "Rejected", RemoteIp(context.HttpContext), TraceId(context.HttpContext));
                return ValueTask.CompletedTask;
            };
            options.AddPolicy(LoginRateLimitPolicy, httpContext =>
            {
                var configuration = httpContext.RequestServices.GetRequiredService<IConfiguration>();
                var permitLimit = configuration.GetValue("Auth:LoginRateLimit:PermitLimit", 5);
                var window = TimeSpan.FromSeconds(configuration.GetValue("Auth:LoginRateLimit:WindowSeconds", 60));
                return RateLimitPartition.GetFixedWindowLimiter(
                    RemoteIp(httpContext),
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = permitLimit,
                        Window = window,
                        QueueLimit = 0,
                        AutoReplenishment = true
                    });
            });
        });
    }

    public static void MapLab03Identity(this WebApplication app)
    {
        app.MapPost("/api/auth/register", RegisterAsync)
            .Produces<RegisteredUserResponse>(StatusCodes.Status201Created)
            .ProducesValidationProblem()
            .ProducesProblem(StatusCodes.Status409Conflict);
        app.MapPost("/api/auth/login", LoginAsync)
            .RequireRateLimiting(LoginRateLimitPolicy)
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status429TooManyRequests);
        app.MapPost("/api/auth/logout", LogoutAsync)
            .RequireAuthorization()
            // ЛР 06: токен перевіряється до SignOutAsync — чужа сторінка не може завершити сеанс.
            .AddEndpointFilter<AntiforgeryFilter>()
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status401Unauthorized);
        // Було: id брався із заголовка X-Demo-UserId без жодної перевірки.
        // Стало: лише verified principal з authentication cookie.
        app.MapGet("/api/me", GetCurrentUserAsync)
            .RequireAuthorization()
            .Produces<CurrentUserResponse>()
            .ProducesProblem(StatusCodes.Status401Unauthorized);
        // Приклад лише mechanics: не повертає identity і не реалізує оцінювану operation.
        app.MapGet("/api/auth/session-check", () => Results.NoContent()).RequireAuthorization();
    }

    // Єдине місце, де з principal дістається id користувача. Значення з тіла чи заголовків
    // запиту сюди не потрапляють: claim NameIdentifier записав сам сервер під час login.
    public static bool TryGetUserId(ClaimsPrincipal principal, out Guid userId) =>
        Guid.TryParse(principal.FindFirstValue(ClaimTypes.NameIdentifier), out userId);

    private static async Task<IResult> RegisterAsync(
        RegistrationInput input,
        UserManager<ApplicationUser> users,
        ILoggerFactory loggerFactory,
        HttpContext httpContext)
    {
        var logger = loggerFactory.CreateLogger(AuthLogCategory);
        var errors = new Dictionary<string, string[]>();

        // Нормалізуємо лише ім'я, email і відображуване ім'я. Пароль — ніколи.
        var userName = input.UserName?.Trim() ?? "";
        var email = input.Email?.Trim() ?? "";
        var displayName = input.DisplayName?.Trim() ?? "";

        if (userName.Length == 0)
            errors["userName"] = ["Ім'я користувача обов'язкове."];
        else if (userName.Length > UserNameMaxLength)
            errors["userName"] = [$"Ім'я користувача не може бути довшим за {UserNameMaxLength} символи."];

        if (email.Length == 0)
            errors["email"] = ["Email обов'язковий."];
        else if (email.Length > EmailMaxLength)
            errors["email"] = [$"Email не може бути довшим за {EmailMaxLength} символів."];

        if (displayName.Length == 0)
            errors["displayName"] = ["Відображуване ім'я обов'язкове."];
        else if (displayName.Length > DisplayNameMaxLength)
            errors["displayName"] = [$"Відображуване ім'я не може бути довшим за {DisplayNameMaxLength} символів."];

        if (string.IsNullOrEmpty(input.Password))
            errors["password"] = ["Пароль обов'язковий."];
        else if (input.Password.Length > PasswordMaxLength)
            errors["password"] = [$"Пароль не може бути довшим за {PasswordMaxLength} символів."];

        if (errors.Count > 0)
            return Results.ValidationProblem(errors);

        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(), UserName = userName, Email = email, DisplayName = displayName
        };
        var result = await users.CreateAsync(user, input.Password!);
        if (!result.Succeeded)
        {
            var codes = result.Errors.Select(error => error.Code).ToArray();
            logger.LogInformation(
                "Auth event {AuthEvent}: result {Result}, codes {IdentityCodes}, trace {TraceId}",
                "Register", "Rejected", codes, TraceId(httpContext));

            // Дубль: окремий 409 без уточнення, що саме зайняте (ім'я чи email).
            if (codes.Any(code => code is "DuplicateUserName" or "DuplicateEmail"))
            {
                return Results.Problem(
                    statusCode: StatusCodes.Status409Conflict,
                    title: "Обліковий запис не створено",
                    detail: "Ім'я користувача або email уже використовується.");
            }

            var identityErrors = new Dictionary<string, string[]>();
            if (codes.Any(code => code.StartsWith("Password", StringComparison.Ordinal)))
                identityErrors["password"] =
                    ["Пароль: щонайменше 10 символів, велика й мала латинські літери, цифра та спецсимвол."];
            if (codes.Contains("InvalidUserName"))
                identityErrors["userName"] = ["Дозволені лише латинські літери, цифри та символи -._@+"];
            if (codes.Contains("InvalidEmail"))
                identityErrors["email"] = ["Некоректний email."];
            if (identityErrors.Count == 0)
                identityErrors["registration"] = ["Реєстрацію не виконано."];
            return Results.ValidationProblem(identityErrors);
        }

        var role = await users.AddToRoleAsync(user, DbSeeder.ReporterRole);
        if (!role.Succeeded) throw new InvalidOperationException("Default role assignment failed.");

        logger.LogInformation(
            "Auth event {AuthEvent}: result {Result}, user {UserId}, trace {TraceId}",
            "Register", "Created", user.Id, TraceId(httpContext));

        // Реєстрація не виконує вхід: cookie не видається.
        return Results.Created("/api/me", new RegisteredUserResponse(user.Id, user.UserName!, user.DisplayName));
    }

    private static async Task<IResult> LoginAsync(
        LoginInput input,
        SignInManager<ApplicationUser> signIn,
        ILoggerFactory loggerFactory,
        HttpContext httpContext)
    {
        var logger = loggerFactory.CreateLogger(AuthLogCategory);
        if (!string.IsNullOrWhiteSpace(input.UserName) && !string.IsNullOrEmpty(input.Password))
        {
            var result = await signIn.PasswordSignInAsync(input.UserName, input.Password, false, false);
            if (result.Succeeded)
            {
                var user = await signIn.UserManager.FindByNameAsync(input.UserName);
                logger.LogInformation(
                    "Auth event {AuthEvent}: result {Result}, user {UserId}, remote {RemoteIp}, trace {TraceId}",
                    "Login", "Succeeded", user?.Id, RemoteIp(httpContext), TraceId(httpContext));
                return Results.NoContent();
            }
        }

        // Невідомий користувач і хибний пароль дають ту саму відповідь (401 problem+json
        // від UseStatusCodePages). У журнал — лише відбиток імені, не введений текст:
        // користувач міг помилково ввести пароль у поле імені.
        logger.LogInformation(
            "Auth event {AuthEvent}: result {Result}, account fingerprint {AccountFingerprint}, remote {RemoteIp}, trace {TraceId}",
            "Login", "Failed", Fingerprint(input.UserName), RemoteIp(httpContext), TraceId(httpContext));
        return Results.Unauthorized();
    }

    private static async Task<IResult> LogoutAsync(
        HttpContext httpContext,
        SignInManager<ApplicationUser> signIn,
        ILoggerFactory loggerFactory)
    {
        if (TryGetUserId(httpContext.User, out var userId))
        {
            var user = await signIn.UserManager.FindByIdAsync(userId.ToString());
            if (user is not null)
            {
                // Серверне завершення сеансу: нова security stamp робить недійсними
                // всі раніше видані cookie цього користувача, а не лише ту, що в браузері.
                await signIn.UserManager.UpdateSecurityStampAsync(user);
            }
        }

        await signIn.SignOutAsync();
        loggerFactory.CreateLogger(AuthLogCategory).LogInformation(
            "Auth event {AuthEvent}: result {Result}, user {UserId}, trace {TraceId}",
            "Logout", "Succeeded", userId, TraceId(httpContext));
        return Results.NoContent();
    }

    private static async Task<IResult> GetCurrentUserAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> users)
    {
        // Ніякого fallback на заявлений клієнтом id: якщо claim некоректний — це помилка сервера.
        if (!TryGetUserId(httpContext.User, out var userId))
            return Results.Problem(statusCode: StatusCodes.Status500InternalServerError);

        var user = await users.FindByIdAsync(userId.ToString());
        if (user is null)
            return Results.Unauthorized();

        var roles = httpContext.User.FindAll(ClaimTypes.Role).Select(claim => claim.Value).Order().ToArray();
        return Results.Ok(new CurrentUserResponse(user.Id, user.UserName!, user.DisplayName, roles));
    }

    private static string RemoteIp(HttpContext httpContext) =>
        httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    private static string TraceId(HttpContext httpContext) =>
        Activity.Current?.Id ?? httpContext.TraceIdentifier;

    // Короткий відбиток нормалізованого імені: дозволяє зіставити спроби щодо одного
    // облікового запису, не зберігаючи у журналі сам введений рядок.
    private static string Fingerprint(string? userName)
    {
        var normalized = (userName ?? "").Trim().ToUpperInvariant();
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..8];
    }
}

public sealed record RegistrationInput(string? UserName, string? Email, string? DisplayName, string? Password);
public sealed record LoginInput(string? UserName, string? Password);

// Відповіді: лише безпечні поля. PasswordHash, SecurityStamp, email, cookie — ніколи.
public sealed record RegisteredUserResponse(Guid Id, string UserName, string DisplayName);
public sealed record CurrentUserResponse(Guid Id, string UserName, string DisplayName, string[] Roles);
