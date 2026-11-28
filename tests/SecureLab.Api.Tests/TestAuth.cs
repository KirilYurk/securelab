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
    public static Task<HttpClient> SessionAsync(this SecureLabApiFactory factory, string userName) =>
        Sessions.GetOrCreateValue(factory)
            .GetOrAdd(userName, name => new Lazy<Task<HttpClient>>(() => factory.LoginAsync(name, SeedPassword)))
            .Value;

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
