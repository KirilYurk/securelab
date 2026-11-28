// ЛР 03: власний браузерний потік. Сеанс тримає лише HttpOnly cookie, яку браузер
// надсилає сам. Нічого не зберігаємо у веб-сховищах браузера, атрибутах DOM чи
// журналі консолі; дані виводимо лише через textContent.
import { apiFetch } from "./api-fetch.js";

const sessionLine = document.querySelector("#session");
const result = document.querySelector("#result");
const profile = document.querySelector("#profile");

function showResult(text) {
  result.textContent = text;
}

function isJson(response) {
  return (response.headers.get("Content-Type") ?? "").includes("json");
}

function clearProfile() {
  profile.hidden = true;
  for (const id of ["profile-userName", "profile-displayName", "profile-roles"]) {
    document.querySelector(`#${id}`).textContent = "";
  }
}

async function describeProblem(response) {
  if (!isJson(response)) return `${response.status}`;
  const problem = await response.json();
  const fieldErrors = problem.errors ? Object.values(problem.errors).flat().join(" ") : "";
  return [`${response.status}`, problem.title, problem.detail, fieldErrors].filter(Boolean).join(" — ");
}

async function refreshProfile() {
  try {
    const response = await apiFetch("/api/me");
    if (response.status === 401) {
      clearProfile();
      sessionLine.textContent = "Не ввійшли.";
      return;
    }
    if (!response.ok || !isJson(response)) {
      clearProfile();
      sessionLine.textContent = `Стан сеансу невідомий (${response.status}).`;
      return;
    }
    const me = await response.json();
    document.querySelector("#profile-userName").textContent = me.userName;
    document.querySelector("#profile-displayName").textContent = me.displayName;
    document.querySelector("#profile-roles").textContent = (me.roles ?? []).join(", ");
    profile.hidden = false;
    sessionLine.textContent = `Сеанс активний: ${me.displayName}.`;
  } catch {
    clearProfile();
    sessionLine.textContent = "Не вдалося перевірити сеанс. Повторіть запит.";
  }
}

async function postJson(path, data) {
  return apiFetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  });
}

document.querySelector("#register").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = Object.fromEntries(new FormData(form));
  form.elements.password.value = "";
  try {
    const response = await postJson("/api/auth/register", data);
    // 201 не виконує вхід: після реєстрації потрібно окремо увійти.
    showResult(response.status === 201
      ? "Реєстрація: 201. Тепер увійдіть."
      : `Реєстрація: ${await describeProblem(response)}`);
  } catch {
    showResult("Помилка мережі під час реєстрації.");
  } finally {
    delete data.password;
  }
});

document.querySelector("#login").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = Object.fromEntries(new FormData(form));
  form.elements.password.value = "";
  try {
    const response = await postJson("/api/auth/login", data);
    // ЛР 06: новий сеанс — старий antiforgery-токен більше не чинний.
    window.SecureLabCsrf.reset();
    showResult(response.status === 204 ? "Login: 204" : `Login: ${await describeProblem(response)}`);
  } catch {
    showResult("Помилка мережі під час входу.");
  } finally {
    delete data.password;
    await refreshProfile();
  }
});

document.querySelector("#logout").addEventListener("click", async () => {
  try {
    // ЛР 06: logout — cookie-мутація, лише з antiforgery-токеном; після виходу токен скидається.
    const response = await window.SecureLabCsrf.mutate("/api/auth/logout", { method: "POST" });
    window.SecureLabCsrf.reset();
    showResult(`Logout: ${response.status}`);
  } catch {
    showResult("Помилка мережі під час виходу.");
  } finally {
    clearProfile();
    // Повторний /api/me підтверджує, що сервер більше не приймає сеанс (очікувано 401).
    await refreshProfile();
  }
});

document.querySelector("#me").addEventListener("click", refreshProfile);

document.querySelector("#incident").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const fields = Object.fromEntries(new FormData(form));
  // Лише поля контракту; власника, статус, id і ролі сервер визначає сам.
  const body = {
    title: fields.title,
    description: fields.description,
    severity: fields.severity,
    occurredAtUtc: new Date(fields.occurredAt).toISOString()
  };
  try {
    // ЛР 06: створення інциденту — cookie-мутація з antiforgery-токеном.
    const response = await window.SecureLabCsrf.mutate("/api/incidents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    if (response.status === 201 && isJson(response)) {
      const created = await response.json();
      showResult(`Інцидент створено: ${created.title} (${created.status}).`);
      form.reset();
    } else {
      showResult(`Створення: ${await describeProblem(response)}`);
    }
  } catch {
    showResult("Помилка мережі під час створення інциденту.");
  }
});

await refreshProfile();
