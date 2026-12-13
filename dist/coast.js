// A small, deterministic coastal print drawn at twice its display size.
(()=>{
const c=document.querySelector("canvas").getContext("2d");
c.scale(2,2);
const ink="#123b34", paper="#f8f6ee", rust="#da5b32", sage="#85a89b";
let seed=29;
const rand=()=>((seed=seed*16807%2147483647)/2147483647);
function path(pts,fill,width=0){
  c.beginPath();
  for(let i=0;i<pts.length;i+=2)c.lineTo(pts[i],pts[i+1]);
  if(width){c.strokeStyle=fill;c.lineWidth=width;c.stroke()}
  else{c.closePath();c.fillStyle=fill;c.fill()}
}
function rect(x,y,w,h,color){c.fillStyle=color;c.fillRect(x,y,w,h)}
function disc(x,y,r,color){c.beginPath();c.arc(x,y,r,0,Math.PI*2);c.fillStyle=color;c.fill()}
function tree(x,y,h,color){
  rect(x-h*.018,y-h,h*.036,h,color);
  for(let i=0;i<14;i++){
    const t=i/14,w=(.025+.15*t)*h*(.7+rand()*.45),a=y-h+t*h*.77;
    path([x,a,x-w,a+h*.2,x,a+h*.16,x+w*.93,a+h*.22],color)
  }
}
c.save();
c.beginPath();c.arc(334,271,251,0,Math.PI*2);c.clip();
rect(0,0,660,540,"#e6e9dc");
disc(236,161,87,rust);
for(let i=0;i<18;i++)rect(130,167+i*5,200,.55+i*.12,"#e6e9dc");
for(let i=0;i<25;i++){
  const y=70+rand()*173,x=rand()*560;
  rect(x,y,rand()*76+6,1,paper);
}
for(let j=0;j<4;j++){
  const col=["#bfd1c3","#99b9ab","#689586","#427769"][j];
  let p=[0,370];
  for(let x=0;x<=670;x+=3){
    const y=217+j*29+Math.sin(x*.021+j*2)*16+Math.sin(x*.043+j)*5+Math.sin(x*.091)*2+rand()*3-36*Math.cos((x-65)*.011);
    p.push(x,y);
    if(j>=2&&rand()<.52)tree(x,y+3,4+rand()*10,col)
  }
  path([...p,670,370],col)
}
rect(0,320,660,224,"#bad2c5");
for(let i=0;i<780;i++){
 const x=rand()*660,y=322+rand()*208;
 const light=Math.abs(x-226)<rand()*42+(y-320)*.23;
 rect(x,y,rand()*45+4,rand()*1.7+.4,light?(rand()<.18?"#dc8b67":paper):[sage,"#dfebdf","#69998e",paper][i%4])
}
for(const [x,y,w] of [[142,130,12],[167,108,8],[110,105,6],[331,149,10],[362,123,7],[314,129,5]]){
 path([x-w,y-4,x-2,y-2,x,y,x+4,y-4,x+w,y-5,x+5,y-2,x,y+3,x-3,y],ink)
}
// Rocky headland, lantern house and striped light tower.
path([240,380,274,363,297,344,334,337,354,319,407,308,458,324,508,279,620,233,657,399,461,399,428,385],ink);
for(let i=0;i<65;i++){const x=270+rand()*300,y=385-Math.min((x-240)*.24,55)*rand();path([x,y,x+10,y-9,x+22,y-11,x+10,y-5],sage)}
for(let i=0;i<53;i++){const x=450+rand()*176;tree(x,344-(x-450)*.22,32+rand()*100,ink)}
path([366,324,382,171,412,171,429,324],ink);
path([372,321,385,176,409,176,420,321],paper);
path([389,321,395,176,409,176,420,321],"#c6d5c9");
path([377,257,381,215,412,215,416,257],rust);
path([393,257,394,215,412,215,416,257],"#b74124");
for(const y of [189,230,270,303])rect(389,y,6,12,ink);
rect(373,165,48,10,ink);rect(380,132,34,32,ink);
rect(385,136,24,24,"#ffcf76");rect(392,136,3,24,ink);rect(401,136,3,24,ink);
path([374,132,397,112,420,132],ink);rect(396,99,2,20,ink);disc(397,102,3,ink);
for(let x=370;x<=425;x+=9)rect(x,154,2,14,ink);
rect(370,153,56,2,ink);rect(369,165,58,4,ink);
rect(329,301,43,32,paper);rect(339,312,8,21,ink);rect(356,312,9,10,ink);
path([320,303,337,284,365,284,375,303],rust);
for(let i=0;i<18;i++)tree(308+rand()*22,345,15+rand()*32,ink);
for(let i=0;i<45;i++){const x=35+rand()*187;tree(x,392+(x-55)*.34,26+rand()*94,ink)}
path([0,318,117,356,158,395,211,415,226,425,260,427,285,444,320,445,365,467,403,489,534,528,0,550],ink);
for(let i=0;i<160;i++){const x=90+rand()*288,y=416+(x-175)*.4+rand()*75;rect(x,y,rand()*22,1,"#356256")}
for(let i=0;i<18000;i++){c.globalAlpha=.12;rect(rand()*660,rand()*540,1,1,i%2?ink:paper)}
c.restore()
})();
