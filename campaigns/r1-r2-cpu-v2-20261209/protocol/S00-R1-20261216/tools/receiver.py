"""Single trial. Run only on the private pilot, with service isolation."""
import asyncio, ipaddress, json, os, re, time

def emit(**fields):
    print(json.dumps(fields), flush=True)

async def main():
    trial = os.environ['RG_S_TRIAL']
    host = ipaddress.IPv4Address(os.environ['RG_S_PILOT'])
    allowed = ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')
    if not any(host in ipaddress.ip_network(n) for n in allowed) or not re.fullmatch('[a-f0-9]{32}',trial):
        raise ValueError('invalid private witness configuration')
    seen = set()
    async def accept(reader, writer):
        port = writer.get_extra_info('sockname')[1]
        event = dict(port=port, accept_ns=time.monotonic_ns(), trial=trial)
        try:
            raw = await asyncio.wait_for(reader.readuntil(b'\n'), 1)
            event.update(receive_ns=time.monotonic_ns(), utc_ns=time.time_ns())
            key = raw[:-1].decode('ascii')
            if not re.fullmatch(fr'{trial}/0[0-4][0-9][0-9]/{port}',key):
                raise ValueError('unmatched marker')
            event.update(id=key, duplicate=key in seen)
            seen.add(key)
        except Exception as exc:
            event['error'] = type(exc).__name__
        finally:
            emit(**event)
            writer.close()
    async with await asyncio.start_server(accept,str(host),32181,limit=96) as left, \
               await asyncio.start_server(accept,str(host),32182,limit=96) as right:
        emit(ready_ns=time.monotonic_ns(),trial=trial)
        await asyncio.gather(left.serve_forever(),right.serve_forever())

if __name__ == '__main__':
    asyncio.run(main())
