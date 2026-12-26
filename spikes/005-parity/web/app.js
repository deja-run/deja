// The same ids, texts and behavior as ../ios/ParityApp.swift, so that both run the same flows.
const byId = (id) => document.getElementById(id);
const show = (id, text) => { byId(id).textContent = text; };

// `launchApp` and `openLink` both load the page, so all state starts over.
const item = new URLSearchParams(location.search).get("item");
if (item) show("item", `Item ${item}`);
fetch("/api/order", { cache: "no-store" })
  .then((response) => response.json())
  .then(({ orderNumber }) => show("order", `Order ${orderNumber}`));

byId("dismiss").addEventListener("click", () => byId("welcome").remove());

const field = byId("field");
field.addEventListener("input", () => show("typed", `Typed: ${field.value}`));
field.addEventListener("keydown", (event) => {
  if (event.key === "Enter") show("submitted", `Submitted: ${field.value}`);
});

let holdTimer;
byId("hold").addEventListener("mousedown", () => {
  holdTimer = setTimeout(() => show("hold_status", "Held"), 400);
});
byId("hold").addEventListener("mouseup", () => clearTimeout(holdTimer));
byId("double").addEventListener("dblclick", () => show("double_status", "Doubled"));

let count = 0;
byId("increment").addEventListener("click", () => show("count", `Count: ${++count}`));

byId("load").addEventListener("click", () => {
  show("load_status", "Loading");
  setTimeout(() => show("load_status", "Loaded"), 1200);
});

let tries = 0;
byId("unstable").addEventListener("click", () => show("unstable_status", ++tries < 2 ? "Not yet" : "Worked"));

byId("carousel").addEventListener("scroll", () => show("swipe_status", "Swiped"));

for (let row = 1; row <= 30; row += 1) {
  const element = document.createElement("li");
  element.textContent = `Row ${row}`;
  byId("rows").append(element);
}
