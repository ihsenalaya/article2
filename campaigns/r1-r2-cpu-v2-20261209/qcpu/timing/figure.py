"""Descriptive plot of usable exchanges, not a population confidence interval."""
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import csv
import gzip

root = Path(__file__).resolve().parent
with gzip.open(root/"analysis/events.csv.gz","rt") as f:
    data = list(csv.DictReader(f))

fig, panels = plt.subplots(1,2,figsize=(11.6,4.7),sharey=True)
colors = ("#00796B","#3153A4","#AD490B")
hosts = ("control-plane","worker-a","worker-b")
for ax, phase, title in zip(panels,("idle-during","load-during"),("Background only","CPU pressure")):
    for color, host, label in zip(colors,hosts,("API host","Worker A","Worker B")):
        values = sorted(int(r["width_ns"])/1e6 for r in data if r["phase"]==phase
                        and r["node"]=="runtimeguard-"+host and r["status"]=="observed")
        ax.step(values,[(len(values)-i)/len(values)*100 for i in range(len(values))],
                where="pre",lw=1.6,label=label,color=color)
    ax.axhline(1,ls="--",color="#485465",lw=1)
    for x in (2,10,50):
        ax.axvline(x,color="#8290A1",ls=":",lw=1.1)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(.05,100)
    ax.set_ylim(.025,120)
    ticks=[.1,.2,.5,1,2,5,10,20,50,100]
    ax.set_xticks(ticks, [str(t) for t in ticks])
    ax.set_yticks([.05,.1,.2,.5,1,2,5,10,20,50,100],["0.05","0.1","0.2","0.5","1","2","5","10","20","50","100"])
    ax.grid(which="major",color="#E1E5EC",lw=.6)
    ax.tick_params(labelsize=9)
    ax.set_title(title,loc="left",fontweight="bold",fontsize=12)
    ax.set_xlabel("Full event interval width (ms)")
    for edge in ("top","right"):
        ax.spines[edge].set_visible(False)
panels[0].set_ylabel("Exchanges at or above width (%)")
panels[1].legend(frameon=False,loc="upper right")
fig.suptitle("Private Azure timing intervals on the pilot clock",x=.07,ha="left",fontsize=16,fontweight="bold")
fig.subplots_adjust(left=.085,right=.98,top=.81,bottom=.22,wspace=.10)
fig.text(.07,.04,"TQ1   /   Middle phases only. Dotted lines mark 2, 10 and 50 ms. Dashed line marks the upper 1% of observed exchanges.",fontsize=9)
fig.savefig(root/"intervals.png",dpi=160,facecolor="white")
