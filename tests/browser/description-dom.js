// ЛР 05 — реальний DOM-тест безпечного рендеру (запускати в Console на /browser-lab.html
// після входу й перезавантаження сторінки). Основа — resources/copyable/description-dom.js;
// розширено: comments[].text, повторний рендер без дублювання, позитивні рядки.
// Вхід: у полі «Guid інциденту» — інцидент, чий description містить маркер ЛР 05.
// Додатково: window.LAB05_COMMENT_FIXTURE — Guid інциденту з маркером у коментарі
// (типово …0001, видимий Alice/Morgan; для іншого користувача частину буде пропущено).
// Позитивні рядки створюються як нові інциденти поточного користувача (локальний стенд;
// видаляються наступним --reset-database).
await (async () => {
  const check = (condition, message) => {
    if (!condition) throw new Error(message);
  };
  const markerTarget = () => document.querySelector("#lab05-marker-target").getAttribute("data-lab05-marker");
  const settle = () => new Promise(resolve => setTimeout(resolve, 500));
  const results = [];

  // 1. Description з маркером: текст без змін, жодного елемента, маркер не виконано.
  const id = document.querySelector("#incident-id").value.trim();
  check(id.length > 0, "Enter the fixture Guid");
  const response = await fetch(`/api/incidents/${encodeURIComponent(id)}`);
  check(response.status === 200, `Unexpected HTTP ${response.status}`);
  const data = await response.json();
  check(data.description.includes("data-lab05-marker"), "Wrong fixture");
  check(markerTarget() === null, "Reload before test");
  await load();
  const box = document.querySelector("#description");
  check(box.textContent === data.description, "Text changed");
  check(box.childElementCount === 0, "Data became HTML elements");
  await settle();
  check(markerTarget() === null, "Marker executed");
  results.push("PASS: persisted description rendered as plain text");

  // 2. Повторний рендер того самого інциденту не дублює вміст.
  const commentsBefore = document.querySelector("#comments").childElementCount;
  await load();
  await load();
  check(box.childNodes.length === 1 && box.textContent === data.description, "Description duplicated on re-render");
  check(document.querySelector("#comments").childElementCount === commentsBefore, "Comments duplicated on re-render");
  results.push("PASS: repeated render replaces content without duplication");

  // 3. comments[].text: кожен коментар — один <p> з одним текстовим вузлом.
  const commentFixture = window.LAB05_COMMENT_FIXTURE ?? "20000000-0000-0000-0000-000000000001";
  const commentResponse = await fetch(`/api/incidents/${commentFixture}`);
  if (commentResponse.status === 200) {
    const withComments = await commentResponse.json();
    check(withComments.comments.some(c => c.text.includes("data-lab05-marker")), "Comment fixture has no marker");
    document.querySelector("#incident-id").value = commentFixture;
    await load();
    await settle();
    const paragraphs = [...document.querySelectorAll("#comments > p")];
    check(paragraphs.length === withComments.comments.length, "Comment count differs");
    paragraphs.forEach((p, index) => {
      check(p.childElementCount === 0, `Comment ${index} became HTML elements`);
      check(p.textContent === withComments.comments[index].text, `Comment ${index} text changed`);
    });
    check(markerTarget() === null, "Comment marker executed");
    results.push(`PASS: ${paragraphs.length} comments rendered as plain text (incl. marker)`);
  } else {
    results.push(`SKIP: comment fixture not visible to this user (HTTP ${commentResponse.status})`);
  }

  // 4. Позитивні рядки: легітимний текст показується буквально.
  const positives = [
    "Користувач O'Brien написав \"терміново\"",
    "5 < 7 і 9 > 3",
    "Київ — Ω",
    "<b>жирний</b> текст",
    "А".repeat(3900)
  ];
  for (const [index, description] of positives.entries()) {
    const created = await fetch("/api/incidents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: `lab05 positive ${index} ${crypto.randomUUID().slice(0, 8)}`, description,
        severity: "Low", occurredAtUtc: new Date().toISOString() })
    });
    check(created.status === 201, `Positive string ${index}: HTTP ${created.status}`);
    document.querySelector("#incident-id").value = (await created.json()).id;
    await load();
    check(box.childNodes.length === 1 && box.childElementCount === 0, `Positive string ${index} became HTML`);
    check(box.textContent === description, `Positive string ${index} changed`);
  }
  results.push(`PASS: ${positives.length} positive strings shown literally`);

  document.querySelector("#incident-id").value = id;
  results.forEach(line => console.log(line));
  return results;
})();
