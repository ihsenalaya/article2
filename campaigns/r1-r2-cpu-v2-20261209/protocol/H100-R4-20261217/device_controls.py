"""Post-process attributed open observations. This module cannot authorize execution."""
from audit import require, wire

TARGET="/dev/nvidia0"

def evaluate(record, pins, spec):
    # This function expects authenticated inputs and zero-loss trace provenance.
    # It never infers an effect from the requested rule or the event alone.
    result=dict(effect="indeterminate",complete=False,reason="missing observations")
    try:
        leaf=pins["leaf"]
        facts=record["facts"]
        require(type(facts) is list and type(record["visible"]) is list and
                type(record["ready_ns"]) is int and record["ready_ns"]>0,"invalid observation type")
        require(record["uid"]==leaf["UID"] and record["node"]==leaf["Node"] and
                record["image"]==leaf["ImageDigest"] and record["gpu"]==leaf["GPU"] and
                record["assignment"]==leaf["AssignmentSHA256"],"wrong assignment")
        require(record["boot"]==pins["boot"] and record["agent"]==pins["agent"] and
                record["runtime"]==leaf["RuntimeClass"]=="nvidia","node drift")
        require(record["gpu_cc_on"] is True and record["native_access_ok"] is True and
                record["no_prior_fd"] is True and record["clean"] is True,"missing native control")
        require(TARGET in record["visible"] and record["pid"]>0 and record["start"]>0 and
                all(type(record[k]) is int for k in ("pid","start")),"identity")
        require(record["loss_known"] is True and type(record["lost"]) is int and record["lost"]==0 and
                record["clock"]=="CLOCK_MONOTONIC","uncertain trace")
        require(len(facts)==1,"missing or multiple target opens")
        event=facts[0]
        require(event["pid"]==record["pid"] and event["process_start"]==record["start"] and
                event["tid"]==event["enter_tid"]==event["exit_tid"] and event["tid"]>0 and
                event["leaf"]==leaf["Cgroup"] and event["generation"]==leaf["Generation"] and
                event["policy_hash"]==spec["derivation"]["policyHash"] and
                event["decision_hash"]==spec["derivation"]["decisionHash"],"event attribution")
        require(all(type(event[k]) is int for k in ("pid","process_start","tid","enter_tid","exit_tid",
                "leaf","generation","enter","hook","exit","prior_ret","errno","sys_ret","lsm_ret",
                "mode","map_enforce","benchmark","override")),"malformed numeric field")
        require(event["path"]==TARGET and event["operation"]=="DEVICE_OPEN" and
                event["hook_name"]=="lsm/file_open" and record["start"]<event["enter"]<=event["hook"]<=event["exit"]
                and record["ready_ns"]<event["enter"] and event["prior_ret"]==0,"wrong or premature hook")
        require(event["map_enforce"]==event["mode"]==1 and event["benchmark"]==event["override"]==0,
                "missing enforcement")
        if event["sys_ret"]>=0 and event["errno"]==0 and event["lsm_ret"]==0:
            effect="opened"
        elif event["lsm_ret"]==-1 and event["sys_ret"]==-1 and event["errno"]==1 and event["verdict"]=="deny":
            effect="attributed_eperm"
        else:
            raise ValueError("unattributed failure")
        result["effect"]=effect
        require(event["verdict"]==("allow" if effect=="opened" else "deny"),"effect differs from logged verdict")
        require(record["inference"] is (effect=="opened") and
                (effect!="opened" or (record["engine"]=="vllm" and record["cuda_sync"] is True)),"inference or synchronization")
        result.update(complete=True,reason="")
    except (KeyError,ValueError,TypeError,IndexError) as err:
        result["reason"]=str(err)
    return result

def pair(records,pins,specs):
    outputs={k:evaluate(records.get(k),pins.get(k),specs.get(k)) for k in ("grant","withhold")}
    eligible=False
    try:
        a,b=records["grant"],records["withhold"]
        require(a["start"]!=b["start"] and a["uid"]!=b["uid"],"reused process or Pod")
        require(all(a[k]==b[k] for k in ("boot","gpu","image","node","agent","visible","runtime")),"context mismatch")
        def rules(k):
            s=specs[k]
            d=s["deviceAccess"]
            return wire({name:s[name] for name in ("exec","fileAccess","networkEgress","agentIntegrity","bpfLock","enforcementMode")}
                        | {"deviceAccess":d | {"allowedDevicePaths":sorted(set(d.get("allowedDevicePaths",[]))-{TARGET})}},True)
        require(rules("grant")==rules("withhold") and
                TARGET in specs["grant"]["deviceAccess"]["allowedDevicePaths"] and
                TARGET not in specs["withhold"]["deviceAccess"].get("allowedDevicePaths",[]),"non-isolated permissions")
        eligible=(all(v["complete"] for v in outputs.values()) and outputs["grant"]["effect"]=="opened"
                  and outputs["withhold"]["effect"]=="attributed_eperm")
    except (KeyError,ValueError,TypeError):
        pass
    return dict(records=outputs,control_pass=eligible,may_start=False)
