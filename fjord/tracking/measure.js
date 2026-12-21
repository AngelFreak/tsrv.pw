window.fjordStart=(enabled,get,cookie)=>{
  if(!enabled()||window.fjordStop)return;
  const id=crypto.randomUUID().replaceAll("-","").slice(0,16), controller=new AbortController();
  const on=(type,fn)=>addEventListener(type,fn,{capture:true,signal:controller.signal});
  const key="__Host-fjordLast";
  let queue=[],last="",used=false,lastInput=Date.now(),depth=0,errors=0,beat=0,closed=false;
  function stop(){
    closed=true;controller.abort();clearInterval(timer);queue=[];delete window.fjordStop;
  }
  window.fjordStop=stop;
  function flush(active){
    if(!enabled())return stop();
    if(closed)return;
    navigator.sendBeacon("/_fjord/events",JSON.stringify([id,active,queue]));
    queue=[];beat=Date.now();
  }
  function add(event){
    if(closed)return;
    queue.push(event);
    if(queue.length>=32)flush(!document.hidden);
  }
  function visit(){
    const now=Date.now(), previous=Number(get(key))||0;
    if(now-previous>=1800000){add("session");if(previous)add("return")}
    if(now-previous>=15000)cookie(key,now,2592000);
  }
  function action(event){
    if(closed||!enabled())return;
    if(!used){used=true;add("interaction")}
    add(event);if(last&&last!==event)add(last+">"+event);
    last=event;lastInput=Date.now();
  }
  const timer=setInterval(()=>{
    if(!enabled())return stop();
    if(document.hidden)return;
    const active=Date.now()-lastInput<30000;
    if(active){visit();add("active5")}
    if((active||queue.length)&&Date.now()-beat>=10000)flush(active);
  },5000);
  if(!document.hidden){visit();add("page");flush(true)}
  else on("pageshow",()=>{if(!beat){visit();add("page");flush(true)}});
  for(const type of ["pointerdown","keydown","wheel","touchstart"])on(type,e=>{if(e.isTrusted)lastInput=Date.now()});
  on("visibilitychange",()=>{
    if(document.hidden)flush(false);
    else {lastInput=Date.now();visit();if(!beat)add("page");flush(true)}
  });
  on("pagehide",()=>{
    if(last==="search"||last==="countrySearch")add("searchExit");
    flush(false);
  });
  on("scroll",()=>{
    const max=document.documentElement.scrollHeight-innerHeight;
    while(max>0&&depth<100&&scrollY+2>=max*(depth+25)/100)add("scroll"+(depth+=25));
  });
  for(const type of ["error","unhandledrejection"])on(type,e=>{
    if(e.target===window&&errors++<5)add(type==="error"?"error":"rejection");
  });
  const click={
    'button[data-action="portYear"],button[data-action="fuelYear"],button[data-action="annualYear"]':"year",".recent article a":"detail",".columns button":"chart","#options.tabs button":"breakdown","#result button.row":"detail",
    "#csv,#export":"csv","#countriesCsv":"countryCsv","#cohorts button":"cohort","#again":"replay",
    "#seeViolence":"violence","#more":"countries",".methodLink":"method","#playerSave":"save",
    "#journeyShare":"share","#playerView":"flavour","#mapReset,#mapExpand":"map"
  };
  on("click",e=>{
    if(!e.isTrusted || !(e.target instanceof Element))return;
    const el=e.target;
    const linkType=el.closest("[data-fjord]")?.dataset.fjord;
    if(["company","project","website","social","contact"].includes(linkType))return action(linkType);
    for(const selector in click)if(el.closest(selector))return action(click[selector]);
    const mode=el.closest("#modes [data-mode]")?.dataset.mode;
    if(["law","violence","counts"].includes(mode))action(mode);
    const link=el.closest("#root nav a");
    if(link){const page=new URL(link.href).searchParams.get("page");if(["trade","energy","ports","directory"].includes(page))action(page)}
  });
  on("change",e=>{
    const el=e.target;
    if(el.matches("#year,#companyYear,.chartHead select"))action("year");
    if(el.matches("#cy"))action("compare");
    if(el.matches("#sector"))action("sector");
  });
  const searched=new WeakSet();
  on("input",e=>{
    const el=e.target;
    if(el.matches("#query,#search,#searchInput")&&!searched.has(el)){
      searched.add(el);action(el.id==="search"?"countrySearch":"search");
    }
  });
  let mapTime=0;
  on("pointerdown",e=>{if(e.target.closest("#map")&&Date.now()-mapTime>2000){mapTime=Date.now();action("map")}});
  if(window.OL){
    OL.on("select",e=>{if(!closed&&e.id&&OL.byId[e.id]){if(e.source==="tree")action("tree");action("style");add("style:"+e.id)}});
    let lastFilter=0;
    OL.on("filters",()=>{if(Date.now()-lastFilter>2000){lastFilter=Date.now();action("filter")}});
    on("fjord-tour",e=>action(e.detail===1?"tourStart":"tourFinish"));
  }
};
