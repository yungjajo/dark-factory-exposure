"""Self-check of Model4 + driver against the REAL frozen stage-3 service (stage-3 features only, no late scans):
the model must reproduce every as_of answer (modulo the stage-4 fields).  python check_model_vs_stage3.py"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
import lib
from hist4 import *
import hist4
svc = NativeService(os.path.join(ROOT, "stage-3"), 18315).start()
class H3(History):
    STEPS=[o for o in History.STEPS if o[0] in ("op_scan","op_advisory","op_flag","op_change","op_tick","op_yank","op_freeze","op_plan")]
    def op_flag(self):
        v=self.m.live(); advs=[a for a in self.live_advs() if a["aid"] not in v.exploited_day]
        if not advs: return
        a=self.rnd.choice(advs); day=self.day()
        r=flag(a["aid"],day); self.expect(r,200); self.m.flag(a["aid"],day)
def strip(x):
    if isinstance(x,dict): return {k:strip(v) for k,v in x.items() if k not in ("accepted_until","amended_day","withdrawn_day")}
    if isinstance(x,list): return [strip(v) for v in x]
    return x
bad=0
try:
    with use_base(svc.url):
        for seed in range(1,6):
            h=H3(seed, late_prob=0)
            for i in range(60): h.step()
            H=h.m.highest
            for a in range(H+1):
                want=strip(h.m.view(a).exposures()); got=strip(view_exposures(a))
                if want!=got: bad+=1; print("EXPO MISMATCH",seed,a,"\n",got,"\n",want); break
                s=summary(q(as_of=a)).body
                if s!=h.m.view(a).summary(): bad+=1; print("SUM MISMATCH",seed,a,s,h.m.view(a).summary()); break
            print("seed",seed,"H",H,"ok")
finally:
    svc.kill()
print("bad",bad)
