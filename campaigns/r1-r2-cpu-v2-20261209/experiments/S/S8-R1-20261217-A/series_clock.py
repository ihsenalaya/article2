"""Shared TQ1 responder for one series, on the worker. Same four-timestamp reply as probe_private_clocks.listen,
but for a bounded time chosen by the orchestrator and for several requesting sockets on the pilot."""
import argparse,json,socket,time
PILOT='10.44.1.30'
def read_clock():return {'realtime_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns()}
def listen(bind,nonce,seconds):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as receiver:
        receiver.bind((bind,0))
        print(json.dumps({'port':receiver.getsockname()[1]}),flush=True)
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            receiver.settimeout(max(0.001,deadline-time.monotonic()))
            try:payload,source=receiver.recvfrom(1024)
            except TimeoutError:break
            received=read_clock()
            if source[0]!=PILOT:continue
            try:request=json.loads(payload)
            except ValueError:continue
            if request.get('nonce')!=nonce:continue
            receiver.sendto(json.dumps({'nonce':nonce,'request_id':request['request_id'],'t2':received,'t3':read_clock()}).encode(),source)
if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('--address',required=True);a.add_argument('--nonce',required=True);a.add_argument('--seconds',type=int,required=True)
    x=a.parse_args()
    assert x.address=='10.44.1.20' and 0<x.seconds<=900 and len(x.nonce)>=16
    listen(x.address,x.nonce,x.seconds)
