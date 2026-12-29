"""Corridor mark: geometry (shapely) -> outlined paths -> layered SVG. One source for every size and appearance."""
import math,sys
from shapely.geometry import LineString,Polygon,MultiPolygon,Point
from shapely.ops import unary_union
QS=32
def scale(p,c,k): return (c[0]+k*(p[0]-c[0]),c[1]+k*(p[1]-c[1]))
P=[(512,170),(790,280),(768,606),(512,854),(256,606),(234,280)]
C=(512,494)
def buf(g,r): return g.buffer(r,quad_segs=QS,join_style="round",cap_style="round")
def taper(a,b,ra,rb,n=1):
    return unary_union([Point(a).buffer(ra,quad_segs=QS),Point(b).buffer(rb,quad_segs=QS)]).convex_hull
def mark(wo=47,wi=39,k=.37,spokes=(0,1,2,3,4,5),fillet=9,solid=False):
    Q=[scale(p,C,k) for p in P]
    parts=[LineString(P+P[:1]).buffer(wo/2,quad_segs=QS,join_style="round")]
    parts.append(Polygon(Q).buffer(wi/2,quad_segs=QS) if solid else LineString(Q+Q[:1]).buffer(wi/2,quad_segs=QS,join_style="round"))
    for i in spokes: parts.append(taper(P[i],Q[i],wo/2*.94,wi/2*.94))
    g=unary_union(parts)
    if fillet: g=buf(buf(g,fillet),-fillet)        # round the inner corners, keep the outer ones
    return g,Q
def polys(g): return [] if g.is_empty else list(g.geoms) if isinstance(g,MultiPolygon) else [g]
def ring(cs):
    """Rebuild a dense ring as L + A commands."""
    pts=list(cs)[:-1]; n=len(pts)
    d=lambda a,b: math.dist(a,b)
    pts=[p for i,p in enumerate(pts) if d(p,pts[i-1])>1e-3]; n=len(pts)
    L=[d(pts[i],pts[(i+1)%n]) for i in range(n)]
    s=max(range(n),key=lambda i:L[i]); pts=pts[s+1:]+pts[:s+1]
    o=f"M{pts[0][0]:.2f} {pts[0][1]:.2f}"; i=0
    def circ(a,b,c):
        ax,ay=a;bx,by=b;cx,cy=c;D=2*(ax*(by-cy)+bx*(cy-ay)+cx*(ay-by))
        if abs(D)<1e-9: return None
        u=((ax*ax+ay*ay)*(by-cy)+(bx*bx+by*by)*(cy-ay)+(cx*cx+cy*cy)*(ay-by))/D
        v=((ax*ax+ay*ay)*(cx-bx)+(bx*bx+by*by)*(ax-cx)+(cx*cx+cy*cy)*(bx-ax))/D
        return u,v,math.dist((u,v),a),D
    while i<n-1:
        j=i+1
        if i+2<n:
            c=circ(pts[i],pts[i+1],pts[i+2])
            if c and c[2]<120:
                j=i+2
                while j+1<n and abs(math.dist(pts[j+1],c[:2])-c[2])<.06 and math.dist(pts[j],pts[j+1])<c[2]*.3: j+=1
                if math.dist(pts[i],pts[i+1])<c[2]*.3 and j-i>=3:
                    o+=f"A{c[2]:.2f} {c[2]:.2f} 0 0 {1 if c[3]>0 else 0} {pts[j][0]:.2f} {pts[j][1]:.2f}"; i=j; continue
                j=i+1
        o+=f"L{pts[j][0]:.2f} {pts[j][1]:.2f}"; i=j
    return o+"Z"
def path(g): return "".join(ring(p.exterior.coords)+"".join(ring(h.coords) for h in p.interiors) for p in polys(g))
def tile(w=1024,q=230.4):
    K=[("L",[(1.42,0)]),("C",[(.7555,0),(.4929,.0929),(.2929,.2929)]),("C",[(.0929,.4929),(0,.7555),(0,1.42)])]
    T=[lambda x,y:(w-x*q,y*q),lambda x,y:(w-y*q,w-x*q),lambda x,y:(x*q,w-y*q),lambda x,y:(y*q,x*q)]
    return "M"+"".join(c+" ".join("%.1f %.1f"%t(*a) for a in p) for t in T for c,p in K)[1:]+"Z"
TILE=tile(); BIG="M-400 -400H1424V1424H-400Z"
FULL="M0 0H1024V1024H0Z"

THEMES={
"dark":dict(bg=("#222224","#161617","#0b0b0c"),
  outline=("#e2e2e4","#b0b0b4","#85858a"),body=("#e6e6e8","#c8c8cb","#a4a4a9"),
  lit="#ffffff",litA=.95,shade="#4b4b52",shadeA=.62,core=None,
  glow=("#ffffff",.17,30),drop=("#000000",.75,12,10),
  panel=("#2c2c2f","#121213"),panelA=.62,deep=("#000000",.75),
  rim=(("#fff",.62),("#fff",.05),("#fff",.42)),hair=("#fff",.16)),
"light":dict(bg=("#ffffff","#f6f6f7","#e6e6e9"),
  outline=("#2a2a2c","#1e1e20","#232325"),body=("#5c5c61","#48484c","#3e3e42"),
  lit="#b4b4ba",litA=.9,shade="#000000",shadeA=.55,core="#000000",
  glow=None,drop=("#1a1a22",.26,18,16),
  panel=("#ffffff","#dcdce1"),panelA=.75,deep=("#b9b9c2",.42),
  rim=(("#fff",1),("#fff",.9),("#fff",1)),hair=("#000",.13)),
}
def svg(theme,size="full",shape=True,uid="",ground=True):
    t=THEMES[theme]
    spec=dict(full=dict(),mid=dict(wo=62,wi=52,k=.38,fillet=6),
              small=dict(wo=92,wi=60,k=.36,spokes=(),solid=True,fillet=0))[size]
    g,Q=mark(**spec); e=dict(full=1,mid=1.35,small=2.1)[size]
    g1=buf(g,-5.5*e); I=lambda n:f"{uid}{n}"
    dM,d1=path(g),path(g1); shape_d=TILE if shape else FULL
    grad=lambda n,c,x1=0,y1=0,x2=0,y2=1024:f'<linearGradient id="{I(n)}" gradientUnits="userSpaceOnUse" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}">'+"".join(f'<stop offset="{i/(len(c)-1):.2f}" stop-color="{a if isinstance(a,str) else a[0]}"'+('' if isinstance(a,str) else f' stop-opacity="{a[1]}"')+'/>' for i,a in enumerate(c))+'</linearGradient>'
    bl=lambda n,s:f'<filter id="{I(n)}" filterUnits="userSpaceOnUse" x="-420" y="-420" width="1864" height="1864" color-interpolation-filters="sRGB"><feGaussianBlur stdDeviation="{s}"/></filter>'
    D=grad("bg",t["bg"])+grad("ol",t["outline"],300,150,724,880)+grad("bd",t["body"],320,150,704,880)
    D+=grad("rm",t["rim"],80,40,944,984)
    D+=f'<clipPath id="{I("t")}"><path d="{shape_d}"/></clipPath><clipPath id="{I("m")}"><path d="{d1}" clip-rule="evenodd"/></clipPath>'
    D+=bl("s1",3.2*e)+bl("s2",5.5*e)+bl("rb",9)+bl("dr",t["drop"][3])+bl("cb",4*e)
    if t["glow"]: D+=bl("gl",t["glow"][2])+bl("g2",9)
    u=lambda n:f'url(#{I(n)})'
    b=f'<rect width="1024" height="1024" fill="{u("bg")}"/>' if ground else ""
    # walls of the corridor: each facet falls off towards the opening
    if size!="small":
        order=[0,1,2,3,4,5]
        lum=[.95,.55,.3,.42,.75,1.0]   # facet i joins vertex i and i+1, lit from upper left
        for i in order:
            a,c2=P[i],P[(i+1)%6];qa,qb=Q[i],Q[(i+1)%6]
            m0=((a[0]+c2[0])/2,(a[1]+c2[1])/2);m1=((qa[0]+qb[0])/2,(qa[1]+qb[1])/2)
            D+=grad(f"p{i}",t["panel"],*m0,*m1)
            al=t["panelA"]*(lum[i] if theme=="dark" else 1.3-lum[i])
            b+=f'<path d="M{a[0]} {a[1]}L{c2[0]} {c2[1]}L{qb[0]:.1f} {qb[1]:.1f}L{qa[0]:.1f} {qa[1]:.1f}Z" fill="{u(f"p{i}")}" opacity="{al:.2f}"/>'
        b+=f'<path d="M'+"L".join(f"{x:.1f} {y:.1f}" for x,y in Q)+f'Z" fill="{t["deep"][0]}" opacity="{t["deep"][1]}"/>'
    if t["glow"]:
        b+=f'<path d="{dM}" fill-rule="evenodd" fill="{t["glow"][0]}" opacity="{t["glow"][1]}" filter="{u("gl")}"/><path d="{dM}" fill-rule="evenodd" fill="#fff" opacity=".1" filter="{u("g2")}"/>'
    c,a,dy,_=t["drop"]; b+=f'<path d="{dM}" fill-rule="evenodd" fill="{c}" opacity="{a}" transform="translate(0 {dy})" filter="{u("dr")}"/>'
    b+=f'<path d="{dM}" fill-rule="evenodd" fill="{u("ol")}"/>'
    inv=lambda dx,dy,col,al,f:f'<path d="{BIG}{d1}" fill-rule="evenodd" fill="{col}" opacity="{al}" transform="translate({dx*e:.1f} {dy*e:.1f})"'+(f' filter="{u(f)}"' if f else '')+'/>'
    b+=f'<g clip-path="{u("m")}"><path d="{d1}" fill-rule="evenodd" fill="{u("bd")}"/>'
    if t["core"]:
        b+=f'<path d="{path(buf(g,-14.5*e))}" fill-rule="evenodd" fill="{t["core"]}" filter="{u("cb")}"/><path d="{path(buf(g,-18*e))}" fill-rule="evenodd" fill="#000" opacity=".7" filter="{u("s1")}"/>'
        b+=inv(3.5,4.5,t["lit"],t["litA"]*.62,"s1")+inv(1.6,2.2,"#c9c9d0",.55,None)
        b+=inv(-2.5,-3,"#77777e",.5,"s1")
    else:
        b+=inv(-6,-8,t["shade"],t["shadeA"],"s2")+inv(5.5,7,t["lit"],t["litA"],"s1")+inv(2,2.6,"#ffffff",.9,None)
    b+='</g>'
    if shape:
        w=26 if theme=="dark" else 34
        b+=f'<path d="{TILE}" fill="none" stroke="{u("rm")}" stroke-width="{w}" filter="{u("rb")}"/><path d="{TILE}" fill="none" stroke="{t["hair"][0]}" stroke-opacity="{t["hair"][1]}" stroke-width="{4 if theme=="dark" else 3}"/>'
    return f'<defs>{D}</defs><g clip-path="{u("t")}">{b}</g>'
def flat(size,color):
    spec=dict(full=dict(),mid=dict(wo=62,wi=52,k=.38,fillet=6),small=dict(wo=92,wi=60,k=.36,spokes=(),solid=True,fillet=0))[size]
    return f'<path fill-rule="evenodd" fill="{color}" d="{path(mark(**spec)[0])}"/>'
def doc(inner,pad=0,w=1024):
    v=1024+2*pad
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{w}" viewBox="{-pad} {-pad} {v} {v}">{inner}</svg>'
