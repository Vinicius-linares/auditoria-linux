// Carrega o painel no jsdom, falando com a central real (HTTPS local), e confere o que aparece.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // só neste teste local com certificado autoassinado
const { JSDOM } = require("jsdom");
const fs = require("fs");
const BASE = "https://127.0.0.1:8443";
const WEB = require("path").join(__dirname, "..", "..", "central", "web") + "/";
let cookie = "";
async function fetchReal(caminho, op = {}) {
  const h = { ...(op.headers || {}), Cookie: cookie };
  const r = await fetch(BASE + caminho, { ...op, headers: h });
  const sc = r.headers.get("set-cookie"); if (sc) cookie = sc.split(";")[0];
  return r;
}
const espera = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  const html = fs.readFileSync(WEB + "index.html", "utf8").replace('<script src="app.js" defer></script>', "");
  const dom = new JSDOM(html, { runScripts: "outside-only", url: BASE + "/" });
  const w = dom.window; w.fetch = fetchReal;
  w.eval(fs.readFileSync(WEB + "app.js", "utf8"));
  w.document.dispatchEvent(new w.Event("DOMContentLoaded"));
  await espera(800);
  const $ = s => w.document.querySelector(s);
  console.log("login visível:", !$("#tela-login").classList.contains("oculto"));
  $("#form-login").querySelector("[name=senha]").value = process.env.SENHA_PAINEL || "";
  $("#form-login").dispatchEvent(new w.Event("submit", { cancelable: true }));
  await espera(1500);
  console.log("app visível:", !$("#app").classList.contains("oculto"));
  console.log("resumo:", $("#resumo").textContent.replace(/\s+/g, " ").trim());
  console.log("linhas atividade:", $("#t-atividade").children.length);
  // filtro: só root, usuário vinicius
  const f = $("#f-atividade"); f.querySelector("[name=usuario]").value = "vinicius"; f.querySelector("[name=como_root]").checked = true; f.querySelector("[name=texto]").value = "shadow";
  f.dispatchEvent(new w.Event("submit", { cancelable: true })); await espera(800);
  console.log("vinicius como root com 'shadow':", [...$("#t-atividade").children].map(tr => tr.textContent.replace(/\s+/g, " ").trim()));
  // sessões
  w.document.querySelector('nav button[data-aba="sessoes"]').click(); await espera(800);
  const linhas = [...$("#t-sessoes").children];
  console.log("sessões:", linhas.length, "|", linhas[0].textContent.replace(/\s+/g, " ").trim());
  (linhas.find(l => l.dataset.ses === process.env.SESSAO) || linhas[0]).click(); await espera(800);
  console.log("cabeçalho sessão:", $("#sessao-cab").textContent.replace(/\s+/g, " ").trim());
  console.log("faixas de alerta:", [...$("#sessao-alertas").children].map(d => d.textContent.trim()));
  console.log("linhas na linha do tempo (sem ruído):", $("#sessao-corpo").querySelectorAll("tr").length);
  w.document.querySelector('.sub-abas button[data-visao="teclas"]').click();
  console.log("digitado:\n" + [...$("#sessao-corpo").querySelectorAll("pre")].map(p => p.textContent).join("\n---\n"));
  w.document.querySelector('.sub-abas button[data-visao="arvore"]').click();
  console.log("árvore (itens):", $("#sessao-corpo").querySelectorAll("li").length);
  // alertas
  w.document.querySelector('nav button[data-aba="alertas"]').click(); await espera(800);
  console.log("alertas alta+média pendentes:", $("#t-alertas").children.length);
  // servidores
  w.document.querySelector('nav button[data-aba="servidores"]').click(); await espera(800);
  console.log("servidores:", [...w.document.querySelectorAll(".servidor h3")].map(h => h.textContent));
  w.document.querySelector(".verificar").click(); await espera(800);
  console.log("verificação:", $("#verificacao").textContent.replace(/\s+/g, " ").trim().slice(0, 300));
  fs.writeFileSync("/tmp/painel-sessao.html", dom.serialize());
  process.exit(0);
})().catch(e => { console.error("ERRO", e); process.exit(1); });
