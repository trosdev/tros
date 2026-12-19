// Offline projection of the site's trefoil, using the material from assets/brand/knot.js.
// In the project root: npm install --prefix build/rope-tools sharp@0.34.5
// Then run node tool/bake_rope.cjs. Flutter needs only rope.mesh and braid.png.
const fs = require('node:fs');
const sharp = require('../build/rope-tools/node_modules/sharp');
const PI = Math.PI, TAU = 2 * PI;
const { sin, cos, floor, max, min, sqrt } = Math;
const clamp = n => min(1, max(0, n));
const dot = (a, b) => a[0]*b[0] + a[1]*b[1] + a[2]*b[2];
const sub = (a, b) => [a[0]-b[0], a[1]-b[1], a[2]-b[2]];
const add = (a, b, k) => [a[0]+b[0]*k, a[1]+b[1]*k, a[2]+b[2]*k];
const unit = a => {
  const r = 1 / sqrt(dot(a,a));
  return [a[0]*r, a[1]*r, a[2]*r];
};
const cross = (a,b) => [a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0]];
const rings = 288, sides = 24;

function trefoil(u) {
  const t=TAU*u;
  return [sin(t)+2*sin(2*t), cos(t)-2*cos(2*t), -1.02*sin(3*t)];
}

// Two over, two under. The tile stores relief and yarn direction for
// individual filaments. Mipmaps filter the threads at grazing angles.
const size=1024;
function weave() {
  const tile=new Uint8ClampedArray(size*size*4);
  let seed=684;
  for (let y=0,p=0; y<size; y++) {
    for (let x=0; x<size; x++) {
      const s=(x+0.5)*16/size, v=(y+0.5)*16/size;
      const a=s+v, b=s-v, i=floor(a), j=floor(b);
      const top=((i+j)&3)<2;
      const across=top ? a : b;
      const along=top ? b : a;
      const phase=top ? (i+b)*0.5 : (a+j-2)*0.5;
      const f=across-floor(across);
      const u=phase-floor(phase);
      const yarn=sin(f*PI);
      const crown=sin(u*PI);
      const thread=f*5+0.125*along+0.08*sin(along*PI);
      const fibre=cos(thread*TAU);
      seed=(Math.imul(seed,1664525)+1013904223)>>>0;
      const noise=seed/4294967296-0.5;
      const tracer=top ? (i&7)===2 : (j&7)===6;
      const dark=tracer && ((top ? j+2 : i)&4)===0 && (f<0.38 || f>0.62);
      const slope=cos(f*PI)*0.42+sin(thread*TAU)*0.29+noise*0.35;
      const rise=cos(u*PI)*0.44;
      tile[p++]=255*(0.62+0.19*yarn**0.42+0.19*crown**0.45+fibre*0.075+noise*0.17);
      tile[p++]=127+98*(slope+rise);
      tile[p++]=127+98*(top ? slope-rise : rise-slope);
      tile[p++]=dark ? 255 : 0;
    }
  }
  return new Uint8Array(tile.buffer);
}


function rotation(x,y,z) {
  const a=cos(x), b=sin(x), c=cos(y), d=sin(y), e=cos(z), f=sin(z);
  return [c*e,c*f,-d, b*d*e-a*f,b*d*f+a*e,b*c, a*d*e+b*f,a*d*f-b*e,a*c];
}


// Parallel transport defines the orientation of the weave. Only the half of each
// cross-section facing the camera is visible, including at the crossings.
const tileSize = 192;
// Each band holds two complete wraps of the yarn. The extra wrap accommodates
// the twist of the tube without a seam across a triangle or between poses.
const blurRadii = [.40, 1.04, 2.48, 5.45];
const vertices = (rings+1)*(sides+1);
const light = unit([-.49,.78,.68]);

function project(pull) {
  const basis = rotation(.31+.105*pull, -.05+.19*pull, .35-.135*pull);
  const rotate = v => [0,1,2].map(j=>v[0]*basis[j]+v[1]*basis[3+j]+v[2]*basis[6+j]);
  const radius = .665 - .012*pull;
  const spine = [], frame = [], tangent = [], distance = [0];
  for(let i=0; i<=rings; i++){
    const [x,y,z] = trefoil(i/rings);
    spine.push([x*(1-.18*pull), y*(1-.22*pull), z*(1-.08*pull)]);
  }
  for(let i=0; i<=rings; i++){
    const prev = spine[i-1] || spine[rings-1];
    const t = unit(sub(spine[i+1] || spine[1], prev));
    tangent.push(t);
    if(i===0) frame.push(unit(cross(t,[0,0,1])));
    else {
      const n = frame[i-1];
      frame.push(unit(add(n,t,-dot(n,t))));
      const v = sub(spine[i],prev);
      distance.push(distance[i-1]+sqrt(dot(v,v)));
    }
  }
  const twist = Math.atan2(dot(tangent[0],cross(frame[rings],frame[0])),dot(frame[0],frame[rings]));
  const xy = new Float32Array(2*vertices), uv = new Float32Array(2*vertices);
  const color = new Uint32Array(vertices), depth = new Float32Array(vertices);
  const facing = new Float32Array(vertices);
  const world = spine.map(rotate);
  let minX=10,maxX=-10,minY=10,maxY=-10,previous=0;
  for(let i=0;i<=rings;i++){
    const t=rotate(tangent[i]), base=rotate(frame[i]);
    const across=unit(cross([0,0,1],t)), forward=cross(t,across);
    const fraction=distance[i]/distance[rings];
    let theta=Math.atan2(dot(across,cross(t,base)),dot(across,base)) - fraction*twist;
    theta += TAU * Math.round((previous-theta)/TAU);
    previous=theta;
    const center=world[i], nearby=[];
    for(let k=0;k<rings;k+=3){
      const offset=Math.abs(i-k);
      if(min(offset,rings-offset)<17) continue;
      const v=sub(world[k],center);
      if(dot(v,v)<15) nearby.push(v);
    }
    for(let j=0;j<=sides;j++){
      const angle=PI*j/sides;
      const n=across.map((v,k)=>v*cos(angle)+forward[k]*sin(angle));
      // Fade the silhouette over about one logical pixel at the default size.
      const rimDistance=min(j,sides-j);
      const edge=rimDistance===0 ? .012 : rimDistance===1 ? -.006 : 0;
      const [x,y,z]=add(center,n,radius+edge);
      const ix=i*(sides+1)+j;
      xy[2*ix]=x;
      xy[2*ix+1]=y;
      depth[ix]=z;
      facing[ix]=n[2];
      uv[2*ix]=fraction*16*tileSize;
      uv[2*ix+1]=(theta+angle)/PI*tileSize;
      minX=min(x,minX); maxX=max(x,maxX);
      minY=min(y,minY); maxY=max(y,maxY);
      let occlusion=0;
      for(const v of nearby) {
        const h=dot(n,v);
        if(h<=radius*.7) continue;
        const l=max(.1,dot(v,v)+radius*(radius-2*h));
        occlusion+=(h-radius*.7)*max(0,1/l-.09)/l;
      }
      const ao=Math.exp(-.245*occlusion);
      const d=dot(light,n);
      const shade=(.45*clamp(.42+.63*d)+.55*clamp(.35+.67*d))*ao;
      // R holds the neutral diffuse term. G and B carry the orange material's
      // midtones and sheen. The app can dye the same weave without a second draw.
      const k=.48+.52*ao;
      const rim=.048*(1-clamp(n[2]))**3*ao;
      const spec=.062*max(0,dot(n,unit([-.49,.78,1.87])))**15*ao+rim;
      const r=clamp(k*(.275+.725*shade**.78)+spec);
      const g=clamp(k*(.019+.30*shade**.63)+spec*.85);
      const b=clamp(k*(.002+.033*shade**.63)+spec*.68);
      const alpha=j===0||j===sides?0:255;
      color[ix]=(alpha<<24)|(Math.round(255*r)<<16)|(Math.round(255*g)<<8)|Math.round(255*b);
    }
  }
  return {xy,uv,color,depth,facing,cx:(minX+maxX)/2,cy:(minY+maxY)/2,span:max(maxX-minX,maxY-minY)};
}

// Estimate how much yarn one pixel covers at a typical Windows window size.
// Projected UV gradients catch both the silhouette and the compressed insides
// of bends. Use the same filter weights in both poses to prevent shimmer.
function footprint({xy,uv,facing},id) {
  const j=id%(sides+1), i=(id-j)/(sides+1);
  const a=2*((i>0?i-1:i)*(sides+1)+j), b=2*((i<rings?i+1:i)*(sides+1)+j);
  const c=2*(j>0?id-1:id), d=2*(j<sides?id+1:id);
  const x=xy[b]-xy[a], y=xy[b+1]-xy[a+1];
  const p=xy[d]-xy[c], q=xy[d+1]-xy[c+1];
  const area=max(.000001,Math.abs(x*q-y*p))*450;
  const gradient=k=>{
    const f=uv[b+k]-uv[a+k], g=uv[d+k]-uv[c+k];
    return Math.hypot(f*q-g*y,g*x-f*p)/area;
  };
  return max(gradient(0),gradient(1),1.35/max(.07,facing[id]));
}

function bakeMesh(){
  const loose=project(0), locked=project(1);
  // One camera scale for both states. Keep arc-length coordinates on the yarn.
  for(let i=0;i<vertices;i++){
    locked.uv[2*i]=loose.uv[2*i];
    for(const shape of [loose,locked]){
      shape.xy[2*i]=.5+.97*(shape.xy[2*i]-shape.cx)/loose.span;
      shape.xy[2*i+1]=.5-.97*(shape.xy[2*i+1]-shape.cy)/loose.span;
    }
  }
  // Opposite strands stay at the same relative depth throughout this pull.
  const cells=[];
  for(let i=0;i<rings;i++) for(let j=0;j<sides;j++){
    const a=i*(sides+1)+j, b=a+sides+1;
    const z=[a,a+1,b,b+1].reduce((sum,k)=>sum+loose.depth[k]+locked.depth[k],0);
    cells.push({z,indices:[a,a+1,b,a+1,b+1,b]});
  }
  const level=Array.from({length:vertices},(_,i)=>{
    const texels=.75*footprint(loose,i)+.25*footprint(locked,i);
    const lod=min(blurRadii.length-1,max(0,Math.log2(texels/1.95)));
    return Math.abs(lod-Math.round(lod))<.08 ? Math.round(lod) : lod;
  });
  // Both ends of the closed trefoil share one seam.
  for(let j=0;j<=sides;j++) level[rings*(sides+1)+j]=level[j];

  // Interleave the filter levels in depth order. Adjacent triangles share the
  // same weights. The whole surface still renders with one drawVertices call.
  const positions=[[],[]], coords=[[],[]], colors=[[],[]];
  const cache=new Map(), indices=[];
  function vertex(id,band) {
    const key=band*vertices+id;
    if(cache.has(key)) return cache.get(key);
    const weight=clamp(band+1-level[id]);
    for(const [k,shape] of [loose,locked].entries()){
      const {xy,uv,color}=shape;
      positions[k].push(xy[2*id],xy[2*id+1]);
      const v=uv[2*id+1]-.5*tileSize;
      if(v<1 || v>=2*tileSize-1) throw Error('Braid crosses filter band');
      coords[k].push(uv[2*id],v+2*band*tileSize);
      const alpha=Math.round((color[id]>>>24)*weight);
      colors[k].push((color[id]&0xffffff)|(alpha<<24));
    }
    const index=cache.size;
    cache.set(key,index);
    return index;
  }
  for(const cell of cells.sort((a,b)=>a.z-b.z)) {
    const levels=cell.indices.map(i=>level[i]);
    for(let band=Math.ceil(max(...levels));band>=Math.floor(min(...levels));band--){
      for(const id of cell.indices) indices.push(vertex(id,band));
    }
  }
  if(cache.size>65535) throw Error('Too many vertices');
  const parts=[new Uint32Array([cache.size,indices.length]),
    ...positions.map(v=>Float32Array.from(v)),...coords.map(v=>Float32Array.from(v)),
    ...colors.map(v=>Uint32Array.from(v)),Uint16Array.from(indices)];
  fs.writeFileSync('assets/brand/rope.mesh',Buffer.concat(parts.map(p=>Buffer.from(p.buffer))));
  console.log('Vertices',cache.size,'triangles',indices.length/3);
}

// Periodic separable Gaussian. Filter across tile boundaries so the moving
// material never exposes a fixed line at the wrap point.
function filtered(src,sigma){
  const n=tileSize, radius=Math.ceil(3*sigma);
  const kernel=Array.from({length:2*radius+1},(_,i)=>Math.exp(-.5*((i-radius)/sigma)**2));
  const sum=kernel.reduce((a,b)=>a+b);
  function pass(data){
    const out=new Float32Array(n*n);
    for(let y=0;y<n;y++) for(let x=0;x<n;x++){
      let total=0;
      for(let i=0;i<kernel.length;i++) total+=data[y*n+(x+i-radius+n)%n]*kernel[i];
      out[x*n+y]=total/sum;
    }
    return out;
  }
  return pass(pass(src));
}

async function bakeWeave(){
  const material=weave();
  const greys=Buffer.alloc(size*size);
  for(let i=0;i<greys.length;i++){
    const luminance=material[4*i]/255;
    const relief=.13*(material[4*i+1]/255-.5)+.2*(material[4*i+2]/255-.5);
    greys[i]=255*clamp((luminance+relief)*(material[4*i+3] ? .15 : 1));
  }
  const n=tileSize;
  const tile=await sharp(greys,{raw:{width:size,height:size,channels:1}})
    .resize(n).greyscale().raw().toBuffer();
  const atlas=Buffer.alloc(blurRadii.length*2*n*n);
  for(const [band,sigma] of blurRadii.entries()){
    const data=filtered(tile,sigma);
    for(let y=0;y<2*n;y++) for(let x=0;x<n;x++){
      atlas[(2*band*n+y)*n+x]=Math.round(data[((y+n/2)%n)*n+x]);
    }
  }
  await sharp(atlas,{raw:{width:n,height:2*n*blurRadii.length,channels:1}})
    .toColourspace('b-w').png().toFile('assets/brand/braid.png');
}

bakeMesh();
bakeWeave().catch(e=>{console.error(e);process.exitCode=1;});
