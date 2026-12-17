"""TQ1 four-timestamp anchors against the shared worker responder, in its own process so that the many Pod threads
of the series cannot delay a sample. Same row format as the sequential pilot."""
import json,signal,socket,sys,time
import probe_private_clocks as clocks
def main(host,port,nonce,path,cadence):
    stop=[False]
    signal.signal(signal.SIGTERM,lambda *_:stop.__setitem__(0,True))
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock,open(path,'x') as f:
        sock.bind((clocks.PILOT,0));sock.connect((host,port));sock.settimeout(0.18)
        index=0
        print('READY',flush=True)
        while not stop[0]:
            request=json.dumps(dict(request_id=index,nonce=nonce)).encode()
            t1=clocks.read_clock()
            sock.send(request)
            try:
                r=json.loads(sock.recv(1024));t4=clocks.read_clock()
                assert r['nonce']==nonce and r['request_id']==index
                row=dict(status='observed',sample=index,t1=t1,t2=r['t2'],t3=r['t3'],t4=t4)
            except (TimeoutError,ConnectionRefusedError):
                row=dict(status='timeout',sample=index,t1=t1)
            f.write(json.dumps(row,separators=(',',':'))+'\n')
            if index%20==0:f.flush()
            index+=1
            time.sleep(cadence)
if __name__=='__main__':
    main(sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4],float(sys.argv[5]))
