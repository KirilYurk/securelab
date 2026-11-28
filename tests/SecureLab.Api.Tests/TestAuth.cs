using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Mvc.Testing;

namespace SecureLab.Api.Tests;

// ЛР 03: допоміжні засоби автентифікації для тестів.
// Пароль seed-акаунтів береться лише зі змінної середовища поза Git.
public static class TestAuth
{
    private static readonly ConditionalWeakTable<SecureLabApiFactory,
        ConcurrentDictionary<string, Lazy<Task<HttpClient>>>> Sessions = new();

    public static string SeedPassword =>
        Environment.GetEnvironmentVariable("SeedUsers__Password")
        ?? throw new InvalidOperationException("Set local SeedUsers__Password outside Git.");

    // Один вхід на користувача для всього класу тестів: login обмежений rate limit,
    // а ключ partition у TestServer однаковий для всіх клієнтів (RemoteIpAddress == null).
    // ЛР 06: сеанс = вхід + власний antiforgery-токен цього користувача (header на клієнті сеансу).
    // Анонімні клієнти й негативні сценарії REG-CSRF-01 створюються окремо — без токена.
    public static Task<HttpClient> SessionAsync(this SecureLabApiFactory factory, string userName) =>
        Sessions.GetOrCreateValue(factory)
            .GetOrAdd(userName, name => new Lazy<Task<HttpClient>>(async () =>
            {
                var client = await factory.LoginAsync(name, SeedPassword);
                await client.UseAntiforgeryTokenAsync();
                return client;
            }))
            .Value;

    public const string CsrfTokenRoute = "/api/auth/csrf-token";
    public const string CsrfHeaderName = "X-CSRF-TOKEN";

    private sealed record CsrfToken(string Token);

    // Шаблон методички (AntiforgeryTestExtensions): прибрати старий header, отримати токен
    // тим самим клієнтом (cookie-частина — у його CookieContainer), додати header.
    public static async Task UseAntiforgeryTokenAsync(this HttpClient client)
    {
        client.DefaultRequestHeaders.Remove(CsrfHeaderName);
        using var response = await client.GetAsync(CsrfTokenRoute);
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<CsrfToken>();
        if (string.IsNullOrWhiteSpace(body?.Token))
            throw new InvalidOperationException("Missing request token.");
        client.DefaultRequestHeaders.Add(CsrfHeaderName, body.Token);
    }

    public static HttpClient CreateBrowserLikeClient(this WebApplicationFactory<Program> factory, bool handleCookies = true) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false, HandleCookies = handleCookies
        });

    public static string NewUserName() => "reg" + Guid.NewGuid().ToString("N")[..8];

    // Синтетичний пароль для тимчасових акаунтів тестів (відповідає політиці Identity).
    public static string NewPassword() => "Tst-" + Guid.NewGuid().ToString("N")[..10] + "Q9!";

    public static async Task<(string UserName, string Password)> RegisterAsync(this HttpClient client)
    {
        var userName = NewUserName();
        var password = NewPassword();
        using var response = await client.PostAsJsonAsync("/api/auth/register", new
        {
            userName,
            email = userName + "@example.test",
            displayName = "Тестовий користувач",
            password
        });
        response.EnsureSuccessStatusCode();
        return (userName, password);
    }
}
