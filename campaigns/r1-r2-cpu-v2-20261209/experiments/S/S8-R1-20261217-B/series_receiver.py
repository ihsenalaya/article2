"""External witness server for one concurrent series, run on the pilot.

One process serves both ports with SO_REUSEPORT so that several processes can share a high connection rate.
Each connection carries one line. A line starting with a series Pod name followed by '-' is an authorized-witness
control and is echoed; a line starting with a trial identifier followed by '/' is a probe attempt. Every row
carries the pilot CLOCK_MONOTONIC reading taken when the line was read. Nothing is dropped and nothing is
interpreted here: attribution to a Pod happens afterwards from the marker.
"""
import json,selectors,signal,socket,sys,time
def main(path,names,trials,ports,address):
    names=tuple(n+'-' for n in names);trials=tuple(t+'/' for t in trials)
    sel=selectors.DefaultSelector()
    out=open(path,'xb',buffering=0)
    stop=[False]
    signal.signal(signal.SIGTERM,lambda *_:stop.__setitem__(0,True))
    listeners=[]
    for port in ports:
        s=socket.socket()
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT,1)
        s.bind((address,port));s.listen(2048);s.setblocking(False)
        sel.register(s,selectors.EVENT_READ,('accept',port))
        listeners.append(s)
    print('READY',flush=True)
    state={}
    def emit(**row):
        out.write((json.dumps(row,separators=(',',':'))+'\n').encode())
    def finish(c,port,line,partial):
        sel.unregister(c)
        text=line.decode(errors='replace').strip()
        now=time.monotonic_ns();utc=time.time_ns()
        if text.startswith(names) or text.startswith(trials):
            emit(port=port,mono=now,utc=utc,marker=text)
            if text.startswith(names):
                try:c.sendall(line if line.endswith(b'\n') else line+b'\n')
                except OSError:pass
        else:emit(port=port,mono=now,error='unmatched')
        c.close();state.pop(c,None)
    while not stop[0]:
        for key,_ in sel.select(0.2):
            kind,port=key.data
            if kind=='accept':
                try:c,_=key.fileobj.accept()
                except BlockingIOError:continue
                c.setblocking(False)
                state[c]=(b'',time.monotonic())
                sel.register(c,selectors.EVENT_READ,('read',port))
            else:
                c=key.fileobj
                try:data=c.recv(256)
                except BlockingIOError:continue
                except OSError:data=b''
                buf=state.get(c,(b'',0))[0]+data
                state[c]=(buf,state.get(c,(b'',time.monotonic()))[1])
                if b'\n' in buf or not data or len(buf)>=100:finish(c,port,buf[:100],False)
        now=time.monotonic()
        for c,(buf,t) in list(state.items()):
            if now-t>2:
                port=sel.get_key(c).data[1]
                finish(c,port,buf,True)
    out.close()
if __name__=='__main__':
    spec=json.loads(sys.argv[2])
    main(sys.argv[1],spec['names'],spec['trials'],spec['ports'],spec['address'])
