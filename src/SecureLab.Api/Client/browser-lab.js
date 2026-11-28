let current;
const id = () => encodeURIComponent(document.querySelector("#incident-id").value.trim());
const status = document.querySelector("#status");

// ЛР 05: єдиний безпечний помічник для обох полів з API (description і comments[].text).
// Значення з БД — недовірений текст: браузер отримує його лише як текстовий вузол,
// а не як HTML-розмітку. Значення не змінюється й не «чиститься» — воно просто ніколи
// не розбирається як HTML. replaceChildren замінює вміст, тож повторний рендер не дублює.
function renderText(element, text) {
  element.replaceChildren(document.createTextNode(text ?? ""));
  return element;
}

async function load() {
  const response = await fetch(`/api/incidents/${id()}`);
  status.textContent = `GET: ${response.status}`;
  if (!response.ok) return;
  current = await response.json();
  document.querySelector("#title").textContent = current.title;
  renderText(document.querySelector("#description"), current.description);
  document.querySelector("#comments").replaceChildren(
    ...(current.comments ?? []).map(comment => renderText(document.createElement("p"), comment.text)));
  document.querySelector("#edit").elements.description.value = current.description;
}
document.querySelector("#load").addEventListener("click", load);
document.querySelector("#edit").addEventListener("submit", async event => {
  event.preventDefault();
  // ЛР 06: створення — cookie-мутація, лише через помічник antiforgery (csrf.js).
  const response = await window.SecureLabCsrf.mutate("/api/incidents", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ title: event.currentTarget.elements.title.value, description: event.currentTarget.elements.description.value,
      severity: "Low", occurredAtUtc: new Date().toISOString() }) });
  status.textContent = `POST: ${response.status}`;
  if (response.ok) {
    const created = await response.json();
    document.querySelector("#incident-id").value = created.id;
    await load();
  }
});
