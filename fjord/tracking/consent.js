(() => {
  const name = {"tsrv.pw":"Teis Angel Clausen","importtal.dk":"Importtal","danmarkistatestik.dk":"Danmark i Statistik","xn--lverden-p1a.dk":"Ølverden"}[location.hostname.replace(/^www\./,"")];
  if (!name || window.top !== window || document.querySelector("fjord-options")) return;
  const host = document.createElement("fjord-options");
  const root = host.attachShadow({mode:"open"});
  document.body.append(host);
  const preference = "__Host-fjord1";
  const cookie = (k,v,age) => {document.cookie=k+"="+v+"; Max-Age="+age+"; SameSite=Strict; Secure; Path=/"};
  const get = k => document.cookie.split("; ").find(x=>x.startsWith(k+"="))?.split("=")[1];
  const privacy = navigator.globalPrivacyControl === true || navigator.doNotTrack==="1";
  const enabled = () => !privacy && get(preference)==="on";
  let loaded=false;
  function start(){
    if(!enabled() || loaded) return;
    loaded=true;
    const script=document.createElement("script");
    script.src="/_fjord/measure.js";
    script.async=true;
    script.onload=()=>window.fjordStart?.(enabled,get,cookie);
    document.head.append(script);
  }
  root.innerHTML=`<style>
  :host{all:initial;position:fixed;left:12px;bottom:12px;z-index:2147483640;font:14px/1.45 system-ui;color:#15353b;color-scheme:light}
  section{box-sizing:border-box;width:min(380px,100vw - 24px);max-height:calc(100dvh - 24px);overflow:auto;background:white;border:1px solid #c8dcd7;border-radius:16px;box-shadow:0 6px 32px #10283824;padding:18px}
  b{font-size:17px}p{margin:8px 0}details{font-size:13px;margin:12px 0}summary,a{color:#065e59;cursor:pointer}
  div{display:flex;gap:8px}button{font:600 14px system-ui;cursor:pointer;color:white;background:#105d55;padding:11px 6px;flex:1;border:1px solid #105d55;border-radius:10px}
  button:hover{background:#15353b}button:focus-visible{outline:3px solid #e8a435;outline-offset:2px}
  #options{font-size:12px;border-radius:20px;padding:7px 12px;color:#16443e;background:#fff;box-shadow:0 2px 6px #0001}
  @media print{:host{display:none}}
  </style><button id="options"></button><section role="region" aria-labelledby="heading" hidden>
  <b id="heading"></b><p></p><details><summary></summary><p></p><a href="mailto:site@tsrv.pw">site@tsrv.pw</a> · <a id="notice"></a></details>
  <div><button id="no"></button><button id="yes"></button></div></section>`;
  const $=q=>root.querySelector(q);
  const panel=$("section"), options=$("#options");
  function language(){
    const t=(da,en)=>document.documentElement.lang.startsWith("en")?en:da;
    options.textContent=t("Privatliv","Privacy");
    $("#heading").textContent=t("Hjælp os med at forbedre siden","Help improve this site");
    $("p").textContent=name+t(" vil gerne bruge egne cookies og Fjord til at måle besøg, funktioner, rækkefølge af handlinger, aktiv tid, rulning og fejl. Frivilligt. Ingen søgetekst eller annoncer."," would like to use first-party cookies and Fjord to measure visits, features, action sequences, active time, scrolling and errors. Optional. No search terms or ads.");
    $("summary").textContent=t("Data, opbevaring og kontakt","Data, retention and contact");
    $("details p").textContent=t("Dit valg huskes i 90 dage. Ved accept gemmer vi tidspunktet for seneste aktivitet i op til 30 dage for at tælle genbesøg. En tilfældig kode for fanen udløber efter 45 sekunders inaktivitet. Fjord gemmer samlede tal uden automatisk sletning. Skift valg under Privatliv. Serveren behandler også IP og browseroplysninger i en separat driftslog. Driftsloggen gemmes i 30 dage og kan indgå i sikkerhedskopier i yderligere 30 dage. Kontakt ","We remember your choice for 90 days. If you agree, we store the last activity time for up to 30 days to count return visits. A random tab code expires after 45 seconds of inactivity. Fjord keeps engagement totals without automatic deletion. Change your choice under Privacy. Separately, server logs process IP and browser details. Logs are kept for 30 days and may remain in backups for up to another 30 days. Contact ")+name+".";
    $("#notice").textContent=t("Privatlivspolitik","Privacy notice");
    $("#notice").href=t("/privacy","/privacy/en");
    $("#yes").textContent=t("Tillad statistik","Allow analytics");
    $("#no").textContent=t("Afvis statistik","Decline analytics");
    if(privacy){$("p").textContent=t("Din browser har fravalgt statistik.","Your browser has opted out of analytics.");$("#yes").hidden=true;$("#no").textContent=t("Luk","Close");}
  }
  language();
  new MutationObserver(language).observe(document.documentElement,{attributes:true,attributeFilter:["lang"]});
  function show(open){panel.hidden=!open;options.hidden=open;}
  options.onclick=()=>{show(true);$("#no").focus()};
  function choose(ok){
    cookie(preference,ok?"on":"off",7776000);
    if(ok) start();
    else {cookie("__Host-fjordLast","",0); window.fjordStop?.();loaded=false;}
    show(false);options.focus({preventScroll:true});
  }
  $("#yes").onclick=()=>choose(true);
  $("#no").onclick=()=>choose(false);
  panel.onkeydown=e=>{if(e.key==="Escape"){show(false);options.focus()}};
  show(!get(preference)&&!privacy&&location.hostname!=="tsrv.pw");
  start();
})();
