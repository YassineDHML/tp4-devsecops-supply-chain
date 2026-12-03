// Interface minimale : liste et creation de notes via l'API REST.
// Le contenu est insere avec textContent (jamais innerHTML) : pas de XSS.
const list = document.getElementById("notes");
const statusEl = document.getElementById("status");

async function refresh() {
  const res = await fetch("/api/notes");
  const notes = await res.json();
  list.replaceChildren(
    ...notes.map((n) => {
      const li = document.createElement("li");
      const t = document.createElement("strong");
      t.textContent = n.title;
      const c = document.createElement("span");
      c.textContent = n.content;
      li.append(t, c);
      return li;
    })
  );
}

document.getElementById("note-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = JSON.stringify({
    title: document.getElementById("title").value,
    content: document.getElementById("content").value,
  });
  const res = await fetch("/api/notes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
  });
  statusEl.textContent = res.ok ? "Note ajoutee" : "Erreur : " + (await res.json()).error;
  if (res.ok) {
    e.target.reset();
    refresh();
  }
});

refresh();
