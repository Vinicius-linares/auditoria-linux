"use strict";
// Painel da central de auditoria. Sem dependências externas.

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const estado = { resumo: null, ultimoIdAtividade: null, sessao: null, visao: "linha" };

const ROTULOS = {
  exec: "comando", teclas: "digitou", sudo: "sudo", privilegio: "virou outro usuário",
  privilegio_fim: "voltou", autenticacao: "autenticação", login: "login", sessao_inicio: "sessão aberta",
  sessao_fim: "sessão fechada", arquivo: "arquivo", syscall: "syscall", config_auditoria: "config. auditoria",
  daemon_auditoria: "auditd", anomalia: "anomalia", conta: "conta", servico: "serviço", agente: "agente", sistema: "sistema",
};
// Processos que rodam sozinhos no login (motd, .bashrc). Só são escondidos na visão da sessão.
const RUIDO = [/update-motd/, /^run-parts/, /lesspipe/, /^dircolors/, /locale-check/, /^groups$/, /debuginfod/,
  /^tr '\\n' ' '$/, /^mesg n$/, /clear_console/, /^uname -[orm]$/, /env -i PATH=/, /^cat$/];

function esc(t) {
  return String(t ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function quando(ts) {
  if (!ts) return "-";
  const d = new Date(ts * 1000);
  const p = n => String(n).padStart(2, "0");
  return `${p(d.getDate())}/${p(d.getMonth() + 1)} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function haQuanto(s) {
  if (s == null) return "nunca";
  if (s < 60) return `há ${s}s`;
  if (s < 3600) return `há ${Math.round(s / 60)} min`;
  if (s < 86400) return `há ${Math.round(s / 3600)} h`;
  return `há ${Math.round(s / 86400)} dias`;
}
function paraEpoch(v) { return v ? String(new Date(v).getTime() / 1000) : ""; }

async function api(caminho, opcoes = {}) {
  const r = await fetch(caminho, { credentials: "same-origin", ...opcoes,
    headers: { "Content-Type": "application/json", "X-Requested-With": "painel", ...(opcoes.headers || {}) } });
  if (r.status === 401 && !caminho.endsWith("/login")) { mostrarLogin(); throw new Error("login"); }
  const d = await r.json();
  if (!r.ok) throw new Error(d.erro || r.statusText);
  return d;
}

function mostrarLogin() { $("#app").classList.add("oculto"); $("#tela-login").classList.remove("oculto"); }

async function entrar(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    await api("/api/v1/login", { method: "POST", body: JSON.stringify({ usuario: f.get("usuario"), senha: f.get("senha") }) });
    $("#erro-login").textContent = "";
    iniciar();
  } catch (e) { $("#erro-login").textContent = e.message; }
}

function como(e) {
  const efetivo = e.tipo === "exec" ? e.usuario_efetivo : e.usuario_real;
  if (!efetivo) return "";
  const elevado = efetivo === "root" && e.usuario && e.usuario !== "root" && e.usuario !== "unset";
  const outro = efetivo !== e.usuario && !elevado && e.usuario !== "unset";
  return `<span class="como ${elevado ? "root" : outro ? "outro" : ""}">${esc(efetivo)}</span>`;
}
function linkSessao(e) {
  if (e.ses == null || e.ses === 4294967295) return "";
  return `<a href="#" class="link-sessao" data-host="${esc(e.host)}" data-ses="${e.ses}" data-boot="${esc(e.boot_id || "")}">#${e.ses}</a>`;
}
function rotuloTipo(e) {
  const falha = e.sucesso === 0 || e.sucesso === false;
  return `<span class="tipo t-${esc(e.tipo)} ${falha ? "falha" : ""}">${esc(ROTULOS[e.tipo] || e.tipo)}${falha ? " ✗" : ""}</span>`;
}

// ---------------- resumo e filtros ----------------
async function carregarResumo() {
  const r = await api("/api/v1/resumo");
  estado.resumo = r;
  $("#resumo").innerHTML = `
    <div><b>${r.hosts}</b><span>servidores</span></div>
    <div><b>${r.eventos_24h}</b><span>eventos nas últimas 24 h</span></div>
    <div><b>${r.comandos_root_24h}</b><span>comandos como root (24 h)</span></div>
    <div class="${r.alertas_pendentes ? "alerta" : ""}"><b>${r.alertas_pendentes}</b><span>alertas graves pendentes</span></div>`;
  const n = $("#n-alertas");
  n.textContent = r.alertas_pendentes;
  n.classList.toggle("oculto", !r.alertas_pendentes);
  for (const s of $$(".sel-host")) {
    const v = s.value;
    s.innerHTML = `<option value="">Todos</option>` + r.servidores.map(h => `<option>${esc(h)}</option>`).join("");
    s.value = v;
  }
  for (const s of $$(".sel-usuario")) {
    const v = s.value;
    s.innerHTML = `<option value="">Todos</option>` + r.usuarios.map(u => `<option>${esc(u)}</option>`).join("");
    s.value = v;
  }
}

function filtros(form) {
  const f = new FormData(form), q = new URLSearchParams();
  for (const [k, v] of f.entries()) {
    if (!v) continue;
    q.set(k, (k === "desde" || k === "ate") ? paraEpoch(v) : v);
  }
  return q;
}

// ---------------- atividade ----------------
async function buscarAtividade(mais = false) {
  const q = filtros($("#f-atividade"));
  q.set("limite", "200");
  if (mais && estado.ultimoIdAtividade) q.set("antes_id", estado.ultimoIdAtividade);
  const linhas = await api("/api/v1/eventos?" + q);
  const html = linhas.map(e => `<tr>
      <td class="nowrap">${quando(e.ts)}</td><td class="nowrap">${esc(e.host)}</td><td>${esc(e.usuario)}</td><td>${como(e)}</td>
      <td>${rotuloTipo(e)}</td><td class="cmd" title="${esc(e.cwd || "")}">${esc(e.cmd)}</td><td>${linkSessao(e)}</td></tr>`).join("");
  $("#t-atividade").innerHTML = (mais ? $("#t-atividade").innerHTML : "") + (html || (mais ? "" : `<tr><td colspan="7" class="vazio">Nada encontrado com esses filtros.</td></tr>`));
  estado.ultimoIdAtividade = linhas.length ? Math.min(...linhas.map(l => l.id)) : null;
  $("#mais-atividade").classList.toggle("oculto", linhas.length < 200);
}

// ---------------- sessões ----------------
async function buscarSessoes() {
  const q = filtros($("#f-sessoes"));
  const linhas = await api("/api/v1/sessoes?" + q);
  $("#t-sessoes").innerHTML = linhas.map(s => `<tr class="clicavel link-sessao" data-host="${esc(s.host)}" data-ses="${s.ses}" data-boot="${esc(s.boot_id || "")}">
      <td class="nowrap">${quando(s.inicio)}</td><td class="nowrap">${s.encerrada ? quando(s.fim) : "<i>aberta?</i>"}</td>
      <td>${esc(s.host)}</td><td>#${s.ses}</td><td>${esc(s.usuario)}</td><td>${esc(s.origem || "local")}</td>
      <td>${s.processos}</td><td>${s.como_root ? `<span class="como root">${s.como_root}</span>` : "0"}</td>
      <td>${s.elevacoes}</td><td>${s.alertas ? `<span class="sev sev-alta">${s.alertas}</span>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="10" class="vazio">Nenhuma sessão.</td></tr>`;
}

async function abrirSessao(host, ses, boot) {
  const q = new URLSearchParams({ host, ses });
  if (boot) q.set("boot", boot);
  estado.sessao = await api("/api/v1/sessao?" + q);
  trocarAba("sessao");
  desenharSessao();
}

function ehRuido(e, ruidoPids) {
  if (e.tipo !== "exec") return false;
  if (ruidoPids.has(e.ppid)) { ruidoPids.add(e.pid); return true; }
  if (RUIDO.some(r => r.test(e.cmd || ""))) { ruidoPids.add(e.pid); return true; }
  return false;
}

function desenharSessao() {
  const s = estado.sessao, evs = s.eventos;
  const usuario = (evs.find(e => e.usuario && e.usuario !== "unset") || {}).usuario || "?";
  const origem = (evs.find(e => e.origem) || {}).origem || "local";
  const contas = [...new Set(evs.filter(e => e.tipo === "privilegio").map(e => `${e.programa} → ${e.conta_destino}`))];
  const root = evs.filter(e => e.tipo === "exec" && e.usuario_efetivo === "root" && usuario !== "root").length;
  $("#sessao-cab").innerHTML = `
    <h2>Sessão #${s.ses} de <b>${esc(usuario)}</b> em <b>${esc(s.host)}</b></h2>
    <div class="fatos">
      <div><span>Início</span>${quando(evs[0]?.ts)}</div>
      <div><span>Última atividade</span>${quando(evs[evs.length - 1]?.ts)}</div>
      <div><span>Origem</span>${esc(origem)}</div>
      <div><span>Comandos como root</span>${root}</div>
      <div><span>Trocas de usuário</span>${esc(contas.join(", ") || "nenhuma")}</div>
      <div><span>Boot</span>${esc((s.boot_id || "").slice(0, 8))}</div>
    </div>`;
  $("#sessao-alertas").innerHTML = s.alertas.filter(a => a.severidade !== "info").map(a =>
    `<div class="faixa sev-${esc(a.severidade)}">${quando(a.ts)} · ${esc(a.titulo)}</div>`).join("");
  const semRuido = $("#sem-ruido").checked, ruidoPids = new Set();
  const visiveis = evs.filter(e => !(semRuido && ehRuido(e, ruidoPids)));
  const corpo = $("#sessao-corpo");
  if (estado.visao === "teclas") {
    const blocos = evs.filter(e => e.tipo === "teclas");
    corpo.innerHTML = blocos.map(e => `<div class="terminal">
        <div class="term-cab">${quando(e.ts)} · digitado como <b>${esc(e.usuario_real)}</b> no ${esc(e.comm || "")}${e.tty ? " (" + esc(e.tty) + ")" : ""}</div>
        <pre>${esc(e.teclas).split("\n").filter(Boolean).map(l => `<span class="prompt">${e.usuario_real === "root" ? "#" : "$"}</span> ${l}`).join("\n")}</pre></div>`).join("")
      || `<p class="vazio">Nada digitado registrado. Ative o pam_tty_audit (veja o README). As teclas chegam quando o shell termina ou o buffer enche.</p>`;
  } else if (estado.visao === "arvore") {
    corpo.innerHTML = arvore(visiveis.filter(e => e.tipo === "exec"));
  } else {
    corpo.innerHTML = `<table class="dados linha-tempo"><tbody>` + visiveis.map(e => {
      if (e.tipo === "teclas") {
        return `<tr class="l-teclas"><td class="nowrap">${quando(e.ts)}</td><td>${rotuloTipo(e)}</td><td>${como(e)}</td>
          <td><pre>${esc(e.teclas)}</pre></td></tr>`;
      }
      return `<tr class="l-${esc(e.tipo)}"><td class="nowrap">${quando(e.ts)}</td><td>${rotuloTipo(e)}</td><td>${como(e)}</td>
        <td class="cmd" title="${esc(e.cwd || "")}">${esc(e.cmd)}${e.cwd && e.tipo === "exec" ? `<span class="cwd">${esc(e.cwd)}</span>` : ""}</td></tr>`;
    }).join("") + `</tbody></table>`;
  }
}

function arvore(execs) {
  const porPid = new Map(), filhos = new Map();
  for (const e of execs) { porPid.set(e.pid, e); }
  const raizes = [];
  for (const e of execs) {
    if (porPid.has(e.ppid) && porPid.get(e.ppid) !== e) {
      if (!filhos.has(e.ppid)) filhos.set(e.ppid, []);
      filhos.get(e.ppid).push(e);
    } else raizes.push(e);
  }
  const no = (e, vistos) => {
    if (vistos.has(e)) return "";
    vistos.add(e);
    const fs = filhos.get(e.pid) || [];
    return `<li><span class="nowrap sutil">${quando(e.ts)}</span> ${como(e)} <code>${esc(e.cmd)}</code>
      <span class="sutil">pid ${e.pid}</span>${fs.length ? `<ul>${fs.map(f => no(f, vistos)).join("")}</ul>` : ""}</li>`;
  };
  const vistos = new Set();
  return `<ul class="arvore">${raizes.map(r => no(r, vistos)).join("")}</ul>`;
}

// ---------------- alertas ----------------
async function buscarAlertas() {
  const q = filtros($("#f-alertas"));
  const linhas = await api("/api/v1/alertas?" + q);
  $("#t-alertas").innerHTML = linhas.map(a => `<tr class="${a.reconhecido ? "reconhecido" : ""}">
      <td class="nowrap">${quando(a.ts)}</td><td><span class="sev sev-${esc(a.severidade)}">${esc(a.severidade)}</span></td>
      <td class="nowrap">${esc(a.host || "")}</td><td>${esc(a.usuario === "unset" ? "(sistema)" : (a.usuario || ""))}</td>
      <td>${esc(a.titulo)} ${a.ses != null && a.ses !== 4294967295 ? `<a href="#" class="link-sessao" data-host="${esc(a.host)}" data-ses="${a.ses}" data-boot="${esc(a.boot_id || "")}">ver sessão</a>` : ""}</td>
      <td>${a.reconhecido ? "" : `<button class="discreto reconhecer" data-id="${a.id}">Reconhecer</button>`}</td></tr>`).join("")
    || `<tr><td colspan="6" class="vazio">Nenhum alerta.</td></tr>`;
}

// ---------------- servidores ----------------
async function carregarServidores() {
  const hs = await api("/api/v1/hosts");
  $("#lista-servidores").innerHTML = hs.map(h => {
    const a = (h.ultimo_pulso || {}).auditd || {};
    const ok = !h.condicoes.length;
    return `<div class="cartao servidor ${ok ? "" : "problema"}">
      <h3>${esc(h.nome)}</h3>
      <div class="fatos">
        <div><span>Último contato</span>${haQuanto(h.sem_contato_s)}</div>
        <div><span>auditd</span>${a.ativo ? "rodando" : "<b class='ruim'>parado</b>"}</div>
        <div><span>Regras</span>${a.regras ?? "?"}${a.imutavel ? " (travadas)" : ""}</div>
        <div><span>Eventos perdidos</span>${a.perdidos ?? "?"}</div>
        <div><span>Eventos guardados</span>${h.eventos}</div>
        <div><span>Último seq</span>${h.ultimo_seq}</div>
      </div>
      ${h.condicoes.map(c => `<span class="sev sev-alta">${esc(c.replaceAll("_", " "))}</span>`).join(" ")}
      <button class="discreto verificar" data-host="${esc(h.nome)}">Verificar integridade</button>
    </div>`;
  }).join("") || `<p class="vazio">Nenhum servidor cadastrado. Use <code>auditoria_central.py host-adicionar NOME</code>.</p>`;
}

async function verificar(host) {
  $("#verificacao").innerHTML = "<p>Verificando…</p>";
  const r = await api("/api/v1/verificar?" + new URLSearchParams({ host }));
  $("#verificacao").innerHTML = r.map(v => `<div class="cartao ${v.integro ? "" : "problema"}">
      <b>${esc(v.host)}</b> · época ${esc(v.epoca)} · ${v.eventos} eventos ·
      ${v.integro ? "<span class='bom'>cadeia íntegra</span>" : "<span class='ruim'>problemas encontrados</span>"}
      ${v.problemas.length ? `<ul>${v.problemas.map(p => `<li>${esc(p)}</li>`).join("")}</ul>` : ""}</div>`).join("");
}

// ---------------- navegação ----------------
function trocarAba(nome) {
  for (const s of $$(".aba")) s.classList.add("oculto");
  $(`#aba-${nome}`).classList.remove("oculto");
  for (const b of $$("nav button")) b.classList.toggle("ativa", b.dataset.aba === nome);
}

async function iniciar() {
  try {
    await api("/api/v1/eu");
  } catch (e) { return; }
  $("#tela-login").classList.add("oculto");
  $("#app").classList.remove("oculto");
  await carregarResumo();
  await buscarAtividade();
}

document.addEventListener("DOMContentLoaded", () => {
  $("#form-login").addEventListener("submit", entrar);
  $("#sair").addEventListener("click", async () => { await api("/api/v1/logout", { method: "POST" }); mostrarLogin(); });
  for (const b of $$("nav button")) b.addEventListener("click", () => {
    trocarAba(b.dataset.aba);
    ({ atividade: buscarAtividade, sessoes: buscarSessoes, alertas: buscarAlertas, servidores: carregarServidores }[b.dataset.aba])();
    carregarResumo();
  });
  $("#f-atividade").addEventListener("submit", e => { e.preventDefault(); buscarAtividade(); });
  $("#mais-atividade").addEventListener("click", () => buscarAtividade(true));
  $("#f-sessoes").addEventListener("submit", e => { e.preventDefault(); buscarSessoes(); });
  $("#f-alertas").addEventListener("submit", e => { e.preventDefault(); buscarAlertas(); });
  $("#voltar").addEventListener("click", () => { trocarAba("sessoes"); buscarSessoes(); });
  $("#sem-ruido").addEventListener("change", desenharSessao);
  for (const b of $$(".sub-abas button")) b.addEventListener("click", () => {
    estado.visao = b.dataset.visao;
    for (const x of $$(".sub-abas button")) x.classList.toggle("ativa", x === b);
    desenharSessao();
  });
  document.body.addEventListener("click", async e => {
    const l = e.target.closest(".link-sessao");
    if (l) { e.preventDefault(); return abrirSessao(l.dataset.host, l.dataset.ses, l.dataset.boot); }
    const r = e.target.closest(".reconhecer");
    if (r) { await api(`/api/v1/alertas/${r.dataset.id}/reconhecer`, { method: "POST" }); buscarAlertas(); carregarResumo(); }
    const v = e.target.closest(".verificar");
    if (v) verificar(v.dataset.host);
  });
  iniciar();
});
