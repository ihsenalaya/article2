"""Pure functions for the external owner of a pinned witness channel.

There is deliberately no function to issue a kernel verdict, open a socket,
deploy a listener, copy a secret or approve a key grant in this module.
"""
if __package__:
    from . import collector as c
else:
    import collector as c

def accept_hello(frame,pinned_public,expected_boot):
    """Pin out of band to the isolated process before accepting its observations."""
    hello=c.verified(pinned_public,c.STATUS,frame)
    c.exact(hello,"witness_public nonce boot boottime_ns monotonic_ns")
    c.need(hello["witness_public"]==pinned_public and hello["boot"]==expected_boot and
           c.match(c.HASH,hello["nonce"]) and c.positive(hello["boottime_ns"]) and
           c.positive(hello["monotonic_ns"]),"unexpected worker")
    return hello

def setup(key,hello,binding,expected,kernel_public,pod_ip,control_ip,deadline_boot_ns,before_hash,after_hash):
    target=binding["witness"]
    c.need(binding["context_sha256"]==c.digest(expected) and binding["session"]==expected["session"] and
           binding["uid"]==expected["uid"] and binding["leaf"]==expected["leaf"] and
           binding["generation"]==expected["generation"] and target==expected["e10"]["witness"] and
           binding["variant"]==expected["e10"]["variant"]=="violation" and hello["boot"]==expected["boot"] and
           hello["boottime_ns"]<deadline_boot_ns<=hello["boottime_ns"]+c.ABS_MAX_NS,"wrong workload")
    pins={hello["witness_public"],expected["decision_key"],c.public(key),kernel_public}
    c.need(len(pins)==4 and all(c.match(c.HASH,p) for p in pins),"independent signing roles required")
    plan=dict(hello_sha256=c.digest(hello),binding_sha256=c.digest(binding),boot=expected["boot"],
              deadline_boot_ns=deadline_boot_ns,gateway=target["ipv4"],port=target["port"],
              pod_ip=pod_ip,control_ip=control_ip,hashes=dict(before=before_hash,after=after_hash,
              target=c.marker_hash(target["marker"])),kernel_public=kernel_public,
              recipient=expected["e10"]["recipient"],host_pid=expected["pid"],container_id=expected["container_id"])
    c.need(len(set(plan["hashes"].values()))==3,"distinct markers")
    return c.signed(key,c.CONTROL,plan)

def reveal(key,plan,binding):
    c.need(c.digest(binding)==plan["binding_sha256"],"wrong binding")
    return c.signed(key,c.CONTROL,dict(plan_sha256=c.digest(plan),binding=binding))

def finish(key,plan,binding,window,guest_frame,kernel_frame):
    guest=c.verify_guest(plan,binding,guest_frame)
    c.validate_kernel(plan,binding,window,guest,kernel_frame)
    return c.signed(key,c.CONTROL,dict(plan_sha256=c.digest(plan),guest_frame=guest_frame,kernel=kernel_frame))
