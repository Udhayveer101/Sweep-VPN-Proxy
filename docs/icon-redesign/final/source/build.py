"""Rebuild every Sweep VPN icon file from mark.py.
Run from the repo root:  uv run --with shapely --with pillow docs/icon-redesign/final/source/build.py
Needs Google Chrome (renders the SVGs) and iconutil."""
import json,os,struct,subprocess,sys,tempfile
from pathlib import Path
from PIL import Image,ImageFilter
sys.path.insert(0,str(Path(__file__).parent))
from mark import svg,flat,doc
ROOT=Path(__file__).resolve().parents[4]; F=ROOT/"docs/icon-redesign/final"
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
tmp=Path(tempfile.mkdtemp())
jobs={}
for th in("dark","light"):
    for s in("full","mid","small"): jobs[f"{th}-{s}"]=lambda u,th=th,s=s:svg(th,s,uid=u)
    jobs[f"{th}-square"]=lambda u,th=th:svg(th,shape=False,uid=u)
    jobs[f"{th}-layer"]=lambda u,th=th:svg(th,shape=False,ground=False,uid=u)
for n,c in(("black","#000"),("white","#fff")):
    jobs[f"mono-{n}"]=lambda u,c=c:flat("full",c); jobs[f"mono-{n}-small"]=lambda u,c=c:flat("small",c)
for n,f in jobs.items(): (F/"svg"/f"{n}.svg").write_text(doc(f("")))
# One Chrome launch: every master on a 4-wide sheet at 2x, then sliced
sheet=tmp/"sheet.html"; H=(len(jobs)+3)//4*1024
sheet.write_text('<body style="margin:0;width:4096px;font-size:0">'+"".join(doc(f(f"j{k}")) for k,f in enumerate(jobs.values())))
subprocess.run([CHROME,"--headless=new",f"--user-data-dir={tmp/'profile'}","--no-first-run","--hide-scrollbars","--force-device-scale-factor=2","--default-background-color=00000000",f"--window-size=4096,{H}",f"--screenshot={tmp/'sheet.png'}",sheet.as_uri()],check=True,capture_output=True,timeout=90)
S=Image.open(tmp/"sheet.png").convert("RGBA"); assert S.size==(8192,2*H),S.size
M={n:S.crop((k%4*2048,k//4*2048,k%4*2048+2048,k//4*2048+2048)) for k,n in enumerate(jobs)}
fit=lambda im,n: im.resize((n,n),Image.LANCZOS)
opt=lambda n:"small" if n<=24 else "mid" if n<=48 else "full"   # optical size for a tile n px wide
for th in("dark","light"):
    for n in(1024,512,256,180,128,120,64,60,48,32,24,16): fit(M[f"{th}-{opt(n)}"],n).save(F/"png"/f"{th}-{n}.png",optimize=True)
for n in("mono-black","mono-white"): fit(M[n],1024).save(F/"png"/f"{n}-1024.png",optimize=True)
# iOS: opaque squares, the system cuts the corners and adds its own rim
ios=ROOT/"Apps/iOS/Assets.xcassets/AppIcon.appiconset"
sq=lambda th:fit(M[f"{th}-square"],1024).convert("RGB")
sq("light").save(ios/"AppIcon-1024.png",optimize=True); sq("dark").save(ios/"AppIcon-dark-1024.png",optimize=True); sq("dark").convert("L").save(ios/"AppIcon-tinted-1024.png",optimize=True)
base=dict(idiom="universal",platform="ios",size="1024x1024")
ap=lambda v:[{"appearance":"luminosity","value":v}]
(ios/"Contents.json").write_text(json.dumps({"images":[dict(filename="AppIcon-1024.png",**base),dict(appearances=ap("dark"),filename="AppIcon-dark-1024.png",**base),dict(appearances=ap("tinted"),filename="AppIcon-tinted-1024.png",**base)],"info":{"author":"xcode","version":1}},indent=2)+"\n")
# Standalone .icns (the app itself uses SweepIcon.icon): dark tile on Apple's 824/1024 grid with its drop shadow
def mac(th,n):
    N=2048;T=round(N*824/1024);o=(N-T)//2
    t=fit(M[f"{th}-{opt(round(n*824/1024))}"],T); c=Image.new("RGBA",(N,N)); sh=Image.new("RGBA",(N,N))
    sh.paste((0,0,0,90),(o,o+20),t.getchannel("A")); sh=sh.filter(ImageFilter.GaussianBlur(20))
    c.alpha_composite(sh); c.alpha_composite(t,(o,o)); return fit(c,n)
iset=tmp/"AppIcon.iconset"; iset.mkdir()
for n in(16,32,128,256,512):
    mac("dark",n).save(iset/f"icon_{n}x{n}.png"); mac("dark",2*n).save(iset/f"icon_{n}x{n}@2x.png")
subprocess.run(["iconutil","-c","icns",str(iset),"-o",str(F/"SweepVPN.icns")],check=True)
# macOS 26+: Icon Composer document that follows light and dark mode
ic=ROOT/"Apps/macOS/SweepIcon.icon"; (ic/"Assets").mkdir(parents=True,exist_ok=True)
for th in("dark","light"): fit(M[f"{th}-layer"],1024).save(ic/"Assets"/f"{th}.png",optimize=True)
g=lambda a,b:{"linear-gradient":[f"srgb:{a:.5f},{a:.5f},{a+.006:.5f},1.00000",f"srgb:{b:.5f},{b:.5f},{b+.006:.5f},1.00000"],"orientation":{"start":{"x":.5,"y":0},"stop":{"x":.5,"y":1}}}
(ic/"icon.json").write_text(json.dumps({"fill-specializations":[{"value":g(.994,.902)},{"appearance":"dark","value":g(.133,.043)}],
 "groups":[{"layers":[{"glass":False,"image-name-specializations":[{"value":"light.png"},{"appearance":"dark","value":"dark.png"},{"appearance":"tinted","value":"dark.png"}],"name":"Corridor"}],"shadow":{"kind":"none","opacity":0},"translucency":{"enabled":False,"value":.5}}],
 "supported-platforms":{"squares":["macOS"]}},indent=2)+"\n")
# Windows: window icon, .ico, and the resource object Go links into the exe
fit(M["dark-full"],256).save(ROOT/"Windows/appicon.png",optimize=True)
W=(16,24,32,48,64,128,256); ims=[fit(M[f"dark-{opt(n)}"],n) for n in W]
ims[-1].save(F/"SweepVPN.ico",sizes=[(n,n) for n in W],append_images=ims[:-1])
ico=(F/"SweepVPN.ico").read_bytes(); cnt=struct.unpack_from("<H",ico,4)[0]; assert cnt==len(W),cnt
ent=[struct.unpack_from("<BBBBHHII",ico,6+16*i) for i in range(cnt)]; blobs=[ico[e[7]:e[7]+e[6]] for e in ent]
grp=struct.pack("<HHH",0,1,cnt)+b"".join(struct.pack("<BBBBHHIH",*e[:7],i+1) for i,e in enumerate(ent))
data=blobs+[grp]
d=lambda ids:struct.pack("<IIHHHH",0,0,0,0,0,ids)
sub=1<<31; o_ico=16+16; o_grp=o_ico+16+8*cnt; o_lang=o_grp+24; o_ent=o_lang+24*(cnt+1); o_dat=o_ent+16*(cnt+1)
sec=d(2)+struct.pack("<IIII",3,sub|o_ico,14,sub|o_grp)
sec+=d(cnt)+b"".join(struct.pack("<II",i+1,sub|(o_lang+24*i)) for i in range(cnt))
sec+=d(1)+struct.pack("<II",1,sub|(o_lang+24*cnt))
sec+=b"".join(d(1)+struct.pack("<II",0x409,o_ent+16*i) for i in range(cnt+1))
pos=o_dat; body=b""; rel=b""
for i,b in enumerate(data):
    sec+=struct.pack("<IIII",pos,len(b),0,0); rel+=struct.pack("<IIH",o_ent+16*i,0,3)   # ADDR32NB
    b+=b"\0"*(-len(b)%8); body+=b; pos+=len(b)
sec+=body
hdr=struct.pack("<HHIIIHH",0x8664,1,0,60+len(sec)+len(rel),1,0,0)
hdr+=struct.pack("<8sIIIIIIHHI",b".rsrc",0,0,len(sec),60,60+len(sec),0,len(data),0,0x40000040)
sym=struct.pack("<8sIhHBB",b".rsrc",0,1,0,3,0)
(ROOT/"Windows/icon_windows_amd64.syso").write_bytes(hdr+sec+rel+sym+struct.pack("<I",4))

# Preview page
k=iter(range(999)); I=lambda th,s,w:doc(svg(th,s,uid=f"v{next(k)}"),w=w).replace("<svg ",'<svg aria-hidden="true" ',1)
row=lambda th:"".join(f'<figure>{I(th,opt(n),n)}<figcaption>{n}</figcaption></figure>' for n in(180,120,60,32,16))
mono=lambda c:"".join(doc(flat(s,c),w=w) for s,w in(("full",150),("full",64),("small",24)))
(F/"index.html").write_text(f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sweep VPN icon</title><style>
:root{{color-scheme:light}}*{{box-sizing:border-box;margin:0}}body{{font:15px/1.5 -apple-system,"Segoe UI",system-ui,sans-serif;background:#d9d9dc;color:#161618}}
.half{{display:grid;grid-template-columns:1fr 1fr}}.half>div{{padding:clamp(28px,6vw,88px);display:grid;justify-items:center;gap:36px;align-content:center}}
.l{{background:#e9e9ec}}.d{{background:#2a2a2d;color:#c9c9ce}}.half svg{{max-width:100%;height:auto}}
.hero>div>svg{{width:min(100%,460px);filter:drop-shadow(0 22px 34px #0000003d)}}
.row{{display:flex;flex-wrap:wrap;gap:22px;align-items:flex-end;justify-content:center}}figure{{display:grid;justify-items:center;gap:8px}}figcaption{{font-size:12px;opacity:.75}}
.mono{{padding-block:44px!important;border-top:1px solid #8884}}@media(max-width:760px){{.half{{grid-template-columns:1fr}}}}
</style></head><body><main><section class="half hero"><div class="l">{I("light","full",460)}<div class="row">{row("light")}</div></div><div class="d">{I("dark","full",460)}<div class="row">{row("dark")}</div></div></section>
<section class="half"><div class="l mono"><div class="row">{mono("#000")}</div></div><div class="d mono"><div class="row">{mono("#fff")}</div></div></section></main></body></html>""")
