const BASE_CHALLENGES = []; // Answer data removed -- served only by the backend, never shipped to the client.
const LEVELS={Easy:20,Medium:15,Hard:10,Expert:5};
const state={level:"Easy",index:0,score:0,wrong:[],results:[],challenges:[],solved:false,solution:false,hint:false};
const el=id=>document.getElementById(id);
const escapeHtml=s=>String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");

function makeChallenges(level){
  const start = level==='Easy' ? 0 : level==='Medium' ? 20 : level==='Hard' ? 35 : 45;
  const count = LEVELS[level];
  return BASE_CHALLENGES.slice(start,start+count).map(c=>({...c,lines:[...c.lines]}));
}
function replayBriefingAnimation(){
  const briefing=el("screen-briefing");
  briefing.classList.remove("active");
  void briefing.offsetWidth;
  briefing.classList.add("active");
}
function showScreen(id){
  document.querySelectorAll(".screen").forEach(s=>s.classList.remove("active"));
  const target=el(id);
  target.classList.add("active");
  if(id==="screen-briefing") replayBriefingAnimation();
}

const levelNames=["Easy","Medium","Hard","Expert"];
let levelSlide=0;
function selectLevel(level){
  state.level=level;
  levelSlide=levelNames.indexOf(level);
  if(levelSlide<0) levelSlide=0;
  updateLevelCarousel();
  el("startBtn").textContent=`Enter ${level} Level →`;
}
function updateLevelCarousel(){
  const track=el("levelTrack");
  track.style.transform=`translateX(-${levelSlide*25}%)`;
  document.querySelectorAll(".level-card").forEach((card,i)=>card.classList.toggle("active",i===levelSlide));
  document.querySelectorAll("#levelDots span").forEach((dot,i)=>dot.classList.toggle("active",i===levelSlide));
  el("levelPrev").disabled=levelSlide===0;
  el("levelNext").disabled=levelSlide===levelNames.length-1;
  state.level=levelNames[levelSlide];
  el("startBtn").textContent=`Enter ${state.level} Level →`;
}
el("levelPrev").addEventListener("click",()=>{if(levelSlide>0){levelSlide--;updateLevelCarousel();}});
el("levelNext").addEventListener("click",()=>{if(levelSlide<3){levelSlide++;updateLevelCarousel();}});
document.querySelectorAll(".level-enter").forEach(b=>b.addEventListener("click",()=>{selectLevel(b.dataset.enter);startGame();}));
el("levelBtn").addEventListener("click",()=>{
  const panel=el("levelPanel");
  panel.scrollIntoView({behavior:"smooth",block:"center"});
  panel.animate([{boxShadow:"0 0 0 rgba(53,244,255,0)"},{boxShadow:"0 0 40px rgba(53,244,255,.25)"},{boxShadow:"0 0 0 rgba(53,244,255,0)"}],{duration:900});
});
el("startBtn").addEventListener("click",startGame);
updateLevelCarousel();

function startGame(){
  state.index=0;state.score=0;state.wrong=[];state.results=[];state.challenges=makeChallenges(state.level);
    el("levelName").textContent=state.level.toUpperCase();el("caseTotal").textContent=state.challenges.length;
  showScreen("screen-game");renderCase();
}
function renderDots(){
  el("dots").innerHTML=state.challenges.map((_,i)=>{
    let c="dot";if(i===state.index)c+=" current";else if(state.results[i])c+=state.results[i].solution?" retried":" solved";return `<div class="${c}"></div>`;
  }).join("");
}
function renderCase(){
  const c=state.challenges[state.index];
  state.wrong[state.index]=state.wrong[state.index]||0;state.solved=false;state.solution=false;state.hint=false;
  el("caseNum").textContent=String(state.index+1).padStart(2,"0");el("caseTitle").textContent=c.title;
  el("langTag").textContent=c.language;el("codeFilename").textContent=c.filename;el("scoreNum").textContent=state.score;
  el("hintTag").textContent="Click the exact unsafe line";
  el("attemptsNote").textContent="";el("attemptsNote").classList.remove("penalty");
  el("hintBox").classList.remove("show");el("hintBox").textContent="";
  el("vulnAnswer").classList.remove("show");el("vulnInput").value="";el("answerFeedback").textContent="";
  el("verdictPanel").classList.remove("show");el("stampOverlay").innerHTML="";
  el("solutionBtn").style.display="inline-flex";el("nextBtn").style.display="none";
  el("solutionBtn").textContent="Solution";
  el("codeBody").innerHTML="";
  c.lines.forEach((line,i)=>{
    const row=document.createElement("button");
    row.className="code-line code-loading";
    row.dataset.idx=i;
    row.innerHTML=`<span class="reticle">▸</span><span class="ln">${i+1}</span><span class="code-text">${escapeHtml(line)||"&nbsp;"}</span>`;
    row.addEventListener("click",()=>handleLine(+row.dataset.idx));
    el("codeBody").appendChild(row);
    setTimeout(()=>row.classList.remove("code-loading"),90+i*55);
  });
  renderDots();
  const beam=el("scanbeam");beam.classList.remove("sweep");void beam.offsetWidth;beam.classList.add("sweep");
}
function showHint(){
  if(state.solved)return;
  state.hint=true;el("hintBox").textContent=`HINT // ${state.challenges[state.index].hint}`;el("hintBox").classList.add("show");
  el("attemptsNote").textContent="Hint revealed — no score penalty.";
}
el("hintBtn").addEventListener("click",showHint);

function openVulnAnswer(){
  if(state.solved)return;
  el("vulnAnswer").classList.add("show");el("vulnInput").focus();
}
function normalize(s){return s.toLowerCase().replace(/[^a-z0-9]/g,"")}
function verifyVulnerability(){
  if(state.solved)return;
  const c=state.challenges[state.index],answer=normalize(el("vulnInput").value),correct=normalize(c.vulnerabilityType);
  const aliases={
    "brokenobjectlevelauthorization":["bola","idor","brokencobjectlevelauthorization"],
    "serversiderequestforgery":["ssrf"],
    "insecuredesserialization":["deserialization"],
    "commandinjection":["oscommandinjection","commandexecution"],
    "informationdisclosure":["sensitiveinformationdisclosure"],
    "brokencryptography":["weakcryptography","insecurecryptography"],
    "prototypepollution":["prototypepollution"]
  };
  let ok=answer===correct || (aliases[correct]||[]).includes(answer);
  if(ok){
    el("answerFeedback").className="answer-feedback good";el("answerFeedback").textContent="✓ Signal verified. Threat vector mapped.";
    el("attemptsNote").textContent="Vector mapped. Review the trace and move to the next layer.";
    solve(100,false);
  }else{
    el("answerFeedback").className="answer-feedback bad";el("answerFeedback").textContent="✕ Not quite. Try the standard vulnerability name or use the hint.";
  }
}
el("vulnSubmit").addEventListener("click",verifyVulnerability);
el("vulnInput").addEventListener("keydown",e=>{if(e.key==="Enter")verifyVulnerability()});

function handleLine(idx){
  if(state.solved)return;
  const c=state.challenges[state.index],lines=document.querySelectorAll(".code-line");
  if(idx===c.flawLineIndex){
    lines[idx].classList.add("correct-line");
    lines.forEach(x=>x.classList.add("locked"));
    openVulnAnswer();
    el("hintTag").textContent="Trace locked — identify the vector";
    el("attemptsNote").textContent="Trace locked. Name the vector to complete the challenge.";
  }else{
    state.wrong[state.index]++;lines[idx].classList.add("wrong-marked","wrong-flash");
    const x=document.createElement("span");x.className="wrong-x";x.textContent="✕ not it";lines[idx].querySelector(".code-text").after(x);
    setTimeout(()=>lines[idx].classList.remove("wrong-flash"),500);
    el("attemptsNote").classList.add("penalty");el("attemptsNote").textContent=`False lead — ${state.wrong[state.index]} miss${state.wrong[state.index]>1?"es":""}.`;
  }
}
function solve(points,usedSolution){
  if(state.solved)return;
  const c=state.challenges[state.index];state.solved=true;state.solution=usedSolution;
  state.score+=points;el("scoreNum").textContent=state.score;
  document.querySelectorAll(".code-line").forEach(x=>x.classList.add("locked"));
  document.querySelectorAll(".code-line")[c.flawLineIndex].classList.add("correct-line");
  el("verdictType").textContent="// "+c.vulnerabilityType;
  el("verdictText").innerHTML=`${c.explanation}<div class="education-title">CORRECTED APPROACH</div><div class="fix-block">${escapeHtml(c.fix)}</div><div class="education-title">PREVENTION</div><div style="margin-top:6px">Validate untrusted input, enforce the appropriate security boundary, use secure framework APIs, and add a regression test for the flaw.</div>`;
  el("verdictPanel").classList.add("show");el("solutionBtn").style.display="none";el("nextBtn").style.display="inline-flex";
  el("nextBtn").textContent=state.index===state.challenges.length-1?"See final report →":"Next case →";
  const stamp=document.createElement("div");stamp.className="stamp";stamp.textContent=usedSolution?"ARCHIVE":"VECTOR VERIFIED";el("stampOverlay").appendChild(stamp);
  state.results[state.index]={title:c.title,type:c.vulnerabilityType,wrong:state.wrong[state.index],points,solution:usedSolution};renderDots();
}
function revealSolution(){
  if(state.solved)return;
  el("hintBox").textContent="SOON // Solution walkthrough will be uploaded on YouTube — stay tuned!!";
  el("hintBox").classList.add("show");
  el("attemptsNote").textContent="Solution walkthrough coming soon on YouTube — stay tuned!!";
  el("attemptsNote").classList.remove("penalty");
}
el("solutionBtn").addEventListener("click",revealSolution);

el("nextBtn").addEventListener("click",()=>{
  if(state.index<state.challenges.length-1){state.index++;renderCase()}
  else{renderResults();showScreen("screen-results")}
});
function renderResults(){
  const max=state.challenges.length*100,pct=Math.max(0,state.score)/max;
  el("finalScore").innerHTML=`${state.score}<span>/${max}</span>`;
  el("finalGrade").textContent=pct>=.9?"Principal Security Engineer":pct>=.7?"Senior Analyst":pct>=.5?"Security Analyst":"Trainee Analyst";
  el("finalNote").textContent="Review the breakdown below to see which challenges were solved directly and which required the solution.";
  el("resultsBreakdown").innerHTML=state.results.map((r,i)=>`<div class="rb-row"><div class="rb-num">${String(i+1).padStart(2,"0")}</div><div class="rb-name">${r.title} <span style="color:#657184">· ${r.type}</span></div><div class="rb-status ${r.solution?"retry":"first"}">${r.solution?"solution used":r.wrong?"retry":"first try"}</div><div class="rb-num" style="width:auto">${r.points>0?"+":""}${r.points}</div></div>`).join("");
}
el("restartBtn").addEventListener("click",()=>{
  showScreen("screen-briefing");
  levelSlide=0;
  updateLevelCarousel();
  window.scrollTo({top:0,behavior:"smooth"});
});

(function boot(){
  const t=el("terminal"),lines=["$ boot CodeRed","[+] loading challenge matrix...","[+] mounting secure training sandbox...","[!] threat simulation: ENABLED","$ hijacking...","$ analyzing vulnerable code...","[OK] CODE RED ONLINE"];let i=0;
  function tick(){if(i<lines.length){t.innerHTML+=`<div class="${lines[i].includes("hijacking")?"hot":lines[i].startsWith("[OK]")?"cyan":""}">${lines[i]}</div>`;i++;setTimeout(tick,220)}}tick();
  setTimeout(()=>{el("boot").classList.add("hide");replayBriefingAnimation();},2350);
})();

/* ---- next inline block ---- */

/* =========================================================================
   SECURITY / BACKEND INTEGRATION LAYER
   Everything below wires the preserved CODE RED UI to the Flask+Postgres
   backend: authentication, CSRF-protected requests, server-verified
   challenge answers, and the dashboard. No visual/CSS changes are made
   here -- only DOM content and event bindings for the new auth + game flow.
   Answers (flaw line index, vulnerability type) are NEVER embedded in this
   file; they only ever come back from the server after a correct guess.
   ========================================================================= */
const API = "/api/v1";

function getCookie(name) {
  const m = document.cookie.match("(^|;)\\s*" + name + "\\s*=\\s*([^;]+)");
  return m ? decodeURIComponent(m.pop()) : null;
}

async function api(path, { method = "GET", body } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (method !== "GET") {
    const csrf = getCookie("cr_csrf");
    if (csrf) headers["X-CSRF-Token"] = csrf;
  }
  const res = await fetch(API + path, {
    method,
    headers,
    credentials: "include",
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch (e) { /* no body */ }
  if (!res.ok) {
    const err = new Error((data && (data.message || (data.details && data.details.join(" ")) || data.error)) || "Request failed");
    err.status = res.status; err.data = data;
    throw err;
  }
  return data;
}

let authUser = null;
let authMode = "login";
let pendingNextLevel = null;

// ---- topbar auth area --------------------------------------------------
function renderAuthArea() {
  const area = el("authArea");
  if (authUser) {
    area.innerHTML =
      `<span style="font:10px var(--mono);color:#8c97a8;letter-spacing:.08em">${escapeHtml(authUser.username).toUpperCase()}</span>` +
      `<button class="btn btn-ghost" id="navDashBtn" style="padding:9px 14px">Dashboard</button>` +
      `<button class="btn btn-ghost" id="navLogoutBtn" style="padding:9px 14px">Sign out</button>`;
    el("navDashBtn").addEventListener("click", showDashboard);
    el("navLogoutBtn").addEventListener("click", doLogout);
  } else {
    area.innerHTML =
      `<button class="btn btn-ghost" id="navLoginBtn" style="padding:9px 14px">Login</button>` +
      `<button class="btn btn-primary" id="navSignupBtn" style="padding:9px 14px">Sign Up</button>`;
    el("navLoginBtn").addEventListener("click", () => openAuthScreen("login"));
    el("navSignupBtn").addEventListener("click", () => openAuthScreen("register"));
  }
}

async function refreshAuth() {
  try {
    const d = await api("/auth/me");
    authUser = d.user;
  } catch (e) {
    authUser = null;
  }
  renderAuthArea();
}

async function doLogout() {
  try { await api("/auth/logout", { method: "POST" }); } catch (e) { /* ignore */ }
  authUser = null;
  renderAuthArea();
  showScreen("screen-briefing");
}

// ---- login / register screen -------------------------------------------
function openAuthScreen(mode, nextLevel) {
  authMode = mode;
  if (nextLevel) pendingNextLevel = nextLevel;
  el("authError").textContent = "";
  el("authIdentifier").value = ""; el("authEmail").value = ""; el("authPassword").value = "";
  if (mode === "login") {
    el("authTitle").textContent = "Sign in";
    el("authFilename").textContent = "login.form";
    el("authEmailLabel").style.display = "none"; el("authEmail").style.display = "none";
    el("authSubmitBtn").textContent = "Sign In →";
    el("authSwitchPrompt").textContent = "Don't have an account?";
    el("authSwitchLink").textContent = "Sign up";
  } else {
    el("authTitle").textContent = "Create account";
    el("authFilename").textContent = "register.form";
    el("authEmailLabel").style.display = "block"; el("authEmail").style.display = "block";
    el("authSubmitBtn").textContent = "Sign Up →";
    el("authSwitchPrompt").textContent = "Already have an account?";
    el("authSwitchLink").textContent = "Sign in";
  }
  showScreen("screen-auth");
}

async function submitAuthForm() {
  const identifier = el("authIdentifier").value.trim();
  const password = el("authPassword").value;
  el("authError").textContent = "";
  try {
    if (authMode === "login") {
      await api("/auth/login", { method: "POST", body: { username: identifier, password } });
    } else {
      const email = el("authEmail").value.trim();
      await api("/auth/register", { method: "POST", body: { username: identifier, email, password } });
    }
  } catch (e) {
    el("authError").textContent = e.message || "Something went wrong.";
    return;
  }
  await refreshAuth();
  if (pendingNextLevel) {
    const lvl = pendingNextLevel; pendingNextLevel = null;
    startGameSecure(lvl);
  } else {
    showScreen("screen-briefing");
  }
}
el("authSubmitBtn").addEventListener("click", submitAuthForm);
el("authPassword").addEventListener("keydown", e => { if (e.key === "Enter") submitAuthForm(); });
el("authEmail").addEventListener("keydown", e => { if (e.key === "Enter") submitAuthForm(); });
el("authSwitchLink").addEventListener("click", e => {
  e.preventDefault();
  openAuthScreen(authMode === "login" ? "register" : "login");
});

// ---- gate level entry behind authentication ----------------------------
function attemptEnterLevel(level) {
  if (!authUser) {
    openAuthScreen("login", level);
    return;
  }
  startGameSecure(level);
}

function bindLevelButtons() {
  const startBtnEl = el("startBtn");
  const freshStart = startBtnEl.cloneNode(true);
  startBtnEl.parentNode.replaceChild(freshStart, startBtnEl);
  freshStart.addEventListener("click", () => attemptEnterLevel(state.level));

  document.querySelectorAll(".level-enter").forEach(btn => {
    const fresh = btn.cloneNode(true);
    btn.parentNode.replaceChild(fresh, btn);
    fresh.addEventListener("click", () => {
      selectLevel(fresh.dataset.enter);
      attemptEnterLevel(fresh.dataset.enter);
    });
  });
}
bindLevelButtons();

// ---- secure game flow: server is the sole authority on answers --------
async function startGameSecure(level) {
  let listResp;
  try {
    listResp = await api(`/challenges?difficulty=${encodeURIComponent(level)}`);
  } catch (e) {
    alert("Could not load challenges: " + (e.message || "error"));
    return;
  }
  if (!listResp.challenges.length) {
    alert("No challenges are available for this level yet.");
    return;
  }
  state.level = level;
  state.index = 0; state.score = 0; state.wrong = []; state.results = [];
  // Only public metadata -- id/title. Lines, hint, flaw index and
  // vulnerability type are fetched per-case from the server and the
  // secret fields are never sent to the client at all.
  state.challenges = listResp.challenges.map(s => ({ id: s.id, title: s.title }));
  el("levelName").textContent = level.toUpperCase();
  el("caseTotal").textContent = state.challenges.length;
  showScreen("screen-game");
  await renderCase();
}

function handleLineSecure(idx, rowEl) {
  if (state.solved || state.lineConfirmed) return;
  const challengeId = state.challenges[state.index].id;
  api(`/challenges/${challengeId}/check-line`, {
    method: "POST",
    body: { attempt_id: state.attemptId, selected_line_index: idx },
  }).then(resp => {
    const lines = document.querySelectorAll(".code-line");
    if (resp.correct) {
      state.lineConfirmed = true;
      lines[idx].classList.add("correct-line");
      lines.forEach(x => x.classList.add("locked"));
      openVulnAnswer();
      el("hintTag").textContent = "Trace locked — identify the vector";
      el("attemptsNote").textContent = "Trace locked. Name the vector to complete the challenge.";
    } else {
      state.wrong[state.index] = resp.wrong_guesses;
      rowEl.classList.add("wrong-marked", "wrong-flash");
      const x = document.createElement("span");
      x.className = "wrong-x"; x.textContent = "✕ not it";
      rowEl.querySelector(".code-text").after(x);
      setTimeout(() => rowEl.classList.remove("wrong-flash"), 500);
      el("attemptsNote").classList.add("penalty");
      el("attemptsNote").textContent = `False lead — ${resp.wrong_guesses} miss${resp.wrong_guesses > 1 ? "es" : ""}.`;
    }
  }).catch(e => {
    el("attemptsNote").textContent = e.message || "Something went wrong.";
  });
}

// Overrides the original client-only renderCase: fetches a fresh
// server-issued attempt (and the case's lines/hint, but never the flaw
// index) every time a case is entered, including via "Next case".
async function renderCase() {
  const idx = state.index;
  const stub = state.challenges[idx];
  let startResp;
  try {
    startResp = await api(`/challenges/${stub.id}/start`, { method: "POST" });
  } catch (e) {
    el("attemptsNote").textContent = "Could not start case: " + (e.message || "error");
    return;
  }
  state.attemptId = startResp.attempt_id;
  state.lineConfirmed = false;
  const c = startResp.challenge;
  Object.assign(stub, { title: c.title, filename: c.filename, language: c.language, hint: c.hint, lines: c.lines });

  state.wrong[idx] = state.wrong[idx] || 0;
  state.solved = false; state.solution = false; state.hint = false;

  el("caseNum").textContent = String(idx + 1).padStart(2, "0"); el("caseTitle").textContent = stub.title;
  el("langTag").textContent = stub.language; el("codeFilename").textContent = stub.filename; el("scoreNum").textContent = state.score;
  el("hintTag").textContent = "Click the exact unsafe line";
  el("attemptsNote").textContent = ""; el("attemptsNote").classList.remove("penalty");
  el("hintBox").classList.remove("show"); el("hintBox").textContent = "";
  el("vulnAnswer").classList.remove("show"); el("vulnInput").value = ""; el("answerFeedback").textContent = "";
  el("verdictPanel").classList.remove("show"); el("stampOverlay").innerHTML = "";
  el("solutionBtn").style.display = "inline-flex"; el("nextBtn").style.display = "none";
  el("solutionBtn").textContent = "Solution";
  el("codeBody").innerHTML = "";
  stub.lines.forEach((line, i) => {
    const row = document.createElement("button");
    row.className = "code-line code-loading";
    row.dataset.idx = i;
    row.innerHTML = `<span class="reticle">▸</span><span class="ln">${i + 1}</span><span class="code-text">${escapeHtml(line) || "&nbsp;"}</span>`;
    row.addEventListener("click", () => handleLineSecure(+row.dataset.idx, row));
    el("codeBody").appendChild(row);
    setTimeout(() => row.classList.remove("code-loading"), 90 + i * 55);
  });
  renderDots();
  const beam = el("scanbeam"); beam.classList.remove("sweep"); void beam.offsetWidth; beam.classList.add("sweep");
}

async function verifyVulnerability() {
  if (state.solved || !state.lineConfirmed) return;
  const challengeId = state.challenges[state.index].id;
  const val = el("vulnInput").value;
  let resp;
  try {
    resp = await api(`/challenges/${challengeId}/submit`, {
      method: "POST",
      body: { attempt_id: state.attemptId, vulnerability_type_answer: val },
    });
  } catch (e) {
    el("answerFeedback").className = "answer-feedback bad";
    el("answerFeedback").textContent = e.message || "Something went wrong.";
    return;
  }
  if (resp.correct) {
    el("answerFeedback").className = "answer-feedback good";
    el("answerFeedback").textContent = "✓ Signal verified. Threat vector mapped.";
    el("attemptsNote").textContent = "Vector mapped. Review the trace and move to the next layer.";
    solveSecure(resp);
  } else {
    el("answerFeedback").className = "answer-feedback bad";
    el("answerFeedback").textContent = "✕ Not quite. Try the standard vulnerability name or use the hint.";
  }
}

function rebindVulnControls() {
  const btn = el("vulnSubmit");
  const freshBtn = btn.cloneNode(true);
  btn.parentNode.replaceChild(freshBtn, btn);
  freshBtn.addEventListener("click", verifyVulnerability);

  const inp = el("vulnInput");
  const freshInp = inp.cloneNode(true);
  inp.parentNode.replaceChild(freshInp, inp);
  freshInp.addEventListener("keydown", e => { if (e.key === "Enter") verifyVulnerability(); });
}
rebindVulnControls();

function solveSecure(resp) {
  const c = state.challenges[state.index];
  state.solved = true; state.solution = false;
  state.score += resp.points_awarded; el("scoreNum").textContent = state.score;
  document.querySelectorAll(".code-line").forEach(x => x.classList.add("locked"));
  el("verdictType").textContent = "// " + resp.vulnerability_type;
  el("verdictText").innerHTML =
    `${escapeHtml(resp.explanation)}<div class="education-title">CORRECTED APPROACH</div>` +
    `<div class="fix-block">${escapeHtml(resp.fix)}</div>` +
    `<div class="education-title">PREVENTION</div>` +
    `<div style="margin-top:6px">Validate untrusted input, enforce the appropriate security boundary, use secure framework APIs, and add a regression test for the flaw.</div>`;
  el("verdictPanel").classList.add("show");
  el("solutionBtn").style.display = "none"; el("nextBtn").style.display = "inline-flex";
  el("nextBtn").textContent = state.index === state.challenges.length - 1 ? "See final report →" : "Next case →";
  const stamp = document.createElement("div");
  stamp.className = "stamp"; stamp.textContent = "VECTOR VERIFIED";
  el("stampOverlay").appendChild(stamp);
  state.results[state.index] = {
    title: c.title, type: resp.vulnerability_type,
    wrong: state.wrong[state.index] || 0, points: resp.points_awarded, solution: false,
  };
  renderDots();
}

// ---- dashboard -----------------------------------------------------------
async function showDashboard() {
  showScreen("screen-dashboard");
  el("dashStats").innerHTML = "";
  el("dashRecent").innerHTML = `<div style="color:#657184;font:11px var(--mono)">Loading...</div>`;
  let d;
  try {
    d = await api("/me/dashboard");
  } catch (e) {
    el("dashRecent").innerHTML = `<div style="color:var(--red);font:11px var(--mono)">Could not load dashboard.</div>`;
    return;
  }
  el("dashStats").innerHTML =
    `<div class="brief-stat"><div class="num">${d.completed_labs}/${d.total_labs}</div><div class="lbl">Completed</div></div>` +
    `<div class="brief-stat"><div class="num">${d.total_score}</div><div class="lbl">Score</div></div>` +
    `<div class="brief-stat"><div class="num">${d.completion_percentage}%</div><div class="lbl">Progress</div></div>` +
    `<div class="brief-stat"><div class="num">${d.leaderboard_position ?? "—"}</div><div class="lbl">Rank</div></div>`;
  el("dashRecent").innerHTML = d.recently_completed.length
    ? d.recently_completed.map((r, i) =>
        `<div class="rb-row"><div class="rb-num">${String(i + 1).padStart(2, "0")}</div>` +
        `<div class="rb-name">${escapeHtml(r.challenge_id)}</div>` +
        `<div class="rb-num" style="width:auto">+${r.points_awarded}</div></div>`
      ).join("")
    : `<div style="color:#657184;font:11px var(--mono)">No completions yet — go find some flaws.</div>`;
  if (d.role === "ADMIN" && d.admin_panel_path) {
    el("dashAdminBtn").style.display = "inline-flex";
    el("dashAdminBtn").onclick = () => { showAdminPanel(); };
  } else {
    el("dashAdminBtn").style.display = "none";
  }
}
el("dashPlayBtn").addEventListener("click", () => { showScreen("screen-briefing"); });
el("dashLogoutBtn").addEventListener("click", doLogout);

// ---- Hall of Fame ---------------------------------------------------------
async function showHallOfFame() {
  showScreen("screen-hall-of-fame");
  el("hofDisabledNote").style.display = "none";
  el("hofContent").style.display = "block";
  el("hofFirstSolver").textContent = "Loading...";
  el("hofPerfectClear").textContent = "Loading...";
  el("hofTopScores").innerHTML = "";
  let d;
  try {
    d = await api("/hall-of-fame");
  } catch (e) {
    el("hofFirstSolver").textContent = "Could not load Hall of Fame.";
    return;
  }
  // stats_included (not the "enabled" site-setting) decides whether we
  // actually have data to render -- an admin gets stats_included:true even
  // while the setting is disabled, so they can preview it.
  if (!d.stats_included) {
    el("hofDisabledNote").style.display = "block";
    el("hofDisabledNote").textContent = "The Hall of Fame is currently private.";
    el("hofContent").style.display = "none";
    return;
  }
  if (!d.enabled && authUser && authUser.role === "ADMIN") {
    el("hofDisabledNote").style.display = "block";
    el("hofDisabledNote").textContent = "This page is currently private to everyone but admins. Enable it from the Admin Panel to make it public.";
  }
  el("hofFirstSolver").innerHTML = d.first_solver
    ? `<strong style="color:var(--cyan)">${escapeHtml(d.first_solver.username)}</strong> drew first blood on case <em>${escapeHtml(d.first_solver.challenge_id)}</em>.`
    : "No completions yet.";
  el("hofPerfectClear").innerHTML = d.perfect_clear
    ? `<strong style="color:var(--cyan)">${escapeHtml(d.perfect_clear.username)}</strong> cleared every case with a perfect ${d.perfect_clear.score}/${d.max_possible_score} score.`
    : `Nobody has cleared all ${d.total_challenges} cases with a perfect score yet.`;
  el("hofTopScores").innerHTML = d.top_scores.length
    ? d.top_scores.map((r, i) =>
        `<div class="rb-row"><div class="rb-num">${String(i + 1).padStart(2, "0")}</div>` +
        `<div class="rb-name">${escapeHtml(r.username)} <span style="color:#657184">· ${r.completed_labs} solved</span></div>` +
        `<div class="rb-num" style="width:auto">${r.score}</div></div>`
      ).join("")
    : `<div style="color:#657184;font:11px var(--mono)">No scores yet.</div>`;
}
el("hallOfFameNavBtn").addEventListener("click", () => { showHallOfFame(); history.pushState({}, "", "/hall-of-fame"); });
el("hofBackBtn").addEventListener("click", () => { showScreen("screen-briefing"); history.pushState({}, "", "/"); });
function switchAdminTab(tab) {
  document.querySelectorAll(".admin-tab").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
  el("adminPanelMembers").style.display = tab === "members" ? "block" : "none";
  el("adminPanelHof").style.display = tab === "hof" ? "block" : "none";
  if (tab === "members") loadAdminMembers();
  if (tab === "hof") loadAdminHofSettings();
}
el("adminTabMembers").addEventListener("click", () => switchAdminTab("members"));
el("adminTabHof").addEventListener("click", () => switchAdminTab("hof"));
el("adminBackBtn").addEventListener("click", () => { showScreen("screen-dashboard"); history.pushState({}, "", "/"); showDashboard(); });

async function showAdminPanel() {
  if (!authUser || authUser.role !== "ADMIN") {
    showScreen("screen-briefing");
    return;
  }
  showScreen("screen-admin");
  switchAdminTab("members");
}

async function loadAdminMembers() {
  const body = el("adminMembersBody");
  body.innerHTML = `<tr><td colspan="7" style="padding:10px;color:#657184">Loading...</td></tr>`;
  let d;
  try {
    d = await api("/admin/leaderboard");
  } catch (e) {
    body.innerHTML = `<tr><td colspan="7" style="padding:10px;color:var(--red)">Could not load members: ${escapeHtml(e.message || "error")}</td></tr>`;
    return;
  }
  if (!d.members.length) {
    body.innerHTML = `<tr><td colspan="7" style="padding:10px;color:#657184">No members yet.</td></tr>`;
    return;
  }
  body.innerHTML = d.members.map(m => `
    <tr style="border-bottom:1px solid var(--line)" data-user-id="${escapeHtml(m.user_id)}">
      <td style="padding:8px 10px">${m.rank}</td>
      <td style="padding:8px 10px">${escapeHtml(m.username)}</td>
      <td style="padding:8px 10px">${escapeHtml(m.role)}</td>
      <td style="padding:8px 10px">${m.total_score}</td>
      <td style="padding:8px 10px">${m.completed_labs}/${m.total_labs} (${m.completion_percentage}%)</td>
      <td style="padding:8px 10px">${m.is_disabled ? '<span style="color:var(--red)">disabled</span>' : '<span style="color:#4ade80">active</span>'}</td>
      <td style="padding:8px 10px;white-space:nowrap">
        ${m.role === "ADMIN" ? "" : `
          <button class="btn btn-ghost admin-row-btn" data-action="${m.is_disabled ? "enable" : "disable"}" style="padding:5px 9px;font-size:10px">${m.is_disabled ? "Enable" : "Disable"}</button>
          <button class="btn btn-ghost admin-row-btn" data-action="reset-password" style="padding:5px 9px;font-size:10px">Reset PW</button>
          <button class="btn btn-ghost admin-row-btn" data-action="delete" style="padding:5px 9px;font-size:10px;color:var(--red)">Delete</button>
        `}
      </td>
    </tr>
  `).join("");

  body.querySelectorAll(".admin-row-btn").forEach(btn => {
    btn.addEventListener("click", () => handleAdminMemberAction(btn));
  });
}

async function handleAdminMemberAction(btn) {
  const row = btn.closest("tr");
  const userId = row.dataset.userId;
  const action = btn.dataset.action;

  if (action === "delete" && !confirm("Permanently delete this user? This cannot be undone.")) return;

  try {
    if (action === "disable") {
      await api(`/admin/users/${userId}/disable`, { method: "POST" });
    } else if (action === "enable") {
      await api(`/admin/users/${userId}/enable`, { method: "POST" });
    } else if (action === "reset-password") {
      const resp = await api(`/admin/users/${userId}/reset-password`, { method: "POST" });
      alert(`New temporary password (copy this now, it will not be shown again):\n\n${resp.temporary_password}`);
    } else if (action === "delete") {
      await api(`/admin/users/${userId}`, { method: "DELETE", body: { confirm: true } });
    }
  } catch (e) {
    alert("Action failed: " + (e.message || "error"));
    return;
  }
  loadAdminMembers();
}

async function loadAdminHofSettings() {
  el("hofToggleStatus").textContent = "Loading...";
  let d;
  try {
    d = await api("/admin/hall-of-fame/settings");
  } catch (e) {
    el("hofToggleStatus").textContent = "Could not load setting.";
    return;
  }
  renderHofToggle(d.enabled);
}
function renderHofToggle(enabled) {
  el("hofToggleBtn").textContent = enabled ? "Disable public visibility" : "Enable public visibility";
  el("hofToggleStatus").textContent = enabled ? "Currently: visible to everyone" : "Currently: admins only";
  el("hofToggleBtn").onclick = async () => {
    try {
      const resp = await api("/admin/hall-of-fame/settings", { method: "PATCH", body: { enabled: !enabled } });
      renderHofToggle(resp.enabled);
    } catch (e) {
      alert("Could not update setting: " + (e.message || "error"));
    }
  };
}

// ---- boot ---------------------------------------------------------------
refreshAuth().then(() => {
  const path = window.location.pathname;
  if (path === "/admin-panel") {
    showAdminPanel();
  } else if (path === "/hall-of-fame") {
    showHallOfFame();
  }
});
