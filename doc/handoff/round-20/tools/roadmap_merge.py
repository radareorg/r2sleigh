#!/usr/bin/env python3
"""Resolve ROADMAP.md row conflicts per row id. Needs diff3 markers (git -c merge.conflictStyle=diff3).
A row only one side changed from the base takes that side; both changed: prefer the built one, else HEAD.
New rows from either side are kept; a row a side deleted (present in base, absent there) is dropped."""
import re,sys
p=sys.argv[1]; L=open(p).read().split('\n'); out=[]; i=0
def rid(x):
    m=re.match(r'^\| (\*\*[^*]+\*\*|D\d+|OR\d+|\d{4}-\d\d-\d\d) \|',x); return m.group(1) if m else None
def built(x):
    cell=x.rstrip().rstrip('|').rsplit('|',1)[-1].strip() if x.count('|')>2 else x
    return not cell.startswith('open')
def keyed(rows): 
    d={}; order=[]
    for x in rows:
        k=rid(x) or ('raw',x)
        if k not in d: order.append(k)
        d[k]=x
    return d,order
while i<len(L):
    if L[i].startswith('<<<<<<< '):
        b=next((j for j in range(i,len(L)) if L[j].startswith('||||||| ')),None)
        m=L.index('=======',i); e=next(j for j in range(m,len(L)) if L[j].startswith('>>>>>>> '))
        if b is None or b>m: sys.exit('need diff3 markers')
        H,ho=keyed(L[i+1:b]); B,_=keyed(L[b+1:m]); T,to=keyed(L[m+1:e])
        order=ho+[k for k in to if k not in H]
        for k in order:
            h,t,base=H.get(k),T.get(k),B.get(k)
            if h is None: pick = None if base is not None else t   # HEAD deleted it
            elif t is None: pick = None if base is not None else h
            elif h==base: pick=t
            elif t==base or t==h: pick=h
            else: pick = t if (built(t) and not built(h)) else h
            if pick is not None: out.append(pick)
        i=e+1
    else: out.append(L[i]); i+=1
open(p,'w').write('\n'.join(out))
