"""Make a single-image, uncompressed OCI archive for the worker's local cache."""
import argparse, io, tarfile, json, hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def sha(data):
    return hashlib.sha256(data).hexdigest()
def encode(obj):
    return json.dumps(obj,separators=(',',':'),sort_keys=True).encode()
def tar(contents):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w',format=tarfile.USTAR_FORMAT) as out:
        for name,(data,mode) in sorted(contents.items()):
            h=tarfile.TarInfo(name)
            h.size=len(data)
            h.mode=mode
            out.addfile(h,io.BytesIO(data))
    return buf.getvalue()
def pack(executable, dest):
    files={}
    def add(typ,data):
        d=sha(data)
        files['blobs/sha256/'+d]=(data,0o644)
        return dict(mediaType='application/vnd.oci.image.'+typ,digest='sha256:'+d,size=len(data))
    data=executable.read_bytes()
    layer=add('layer.v1.tar', tar({'runtime-guard-launcher':(data,0o755)}))
    config=add('config.v1+json',encode(dict(architecture='amd64',os='linux',
        rootfs=dict(type='layers',diff_ids=[layer['digest']]),config=dict(Entrypoint=['/runtime-guard-launcher']))))
    manifest=add('manifest.v1+json',encode(dict(schemaVersion=2,mediaType='application/vnd.oci.image.manifest.v1+json',
                                        config=config,layers=[layer])))
    tag='localhost/runtimeguard-a3:'+sha(data)[:16]
    manifest.update(annotations={'io.containerd.image.name':tag,'org.opencontainers.image.ref.name':tag})
    files['index.json']=(encode(dict(schemaVersion=2,manifests=[manifest])),0o644)
    files['oci-layout']=(encode(dict(imageLayoutVersion='1.0.0')),0o644)
    archive=tar(files)
    dest.write_bytes(archive)
    return dict(tag=tag,digest=manifest['digest'],image_id=config['digest'],layer=layer['digest'],
        launcher_sha256=sha(data),tar_sha256=sha(archive),go='go1.27.5',source='faf5886d3e02e253323d99ceb4e2c3cd056faa4c',
        launcher_source=sha((ROOT/'launcher/main.go').read_bytes()))
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('binary',type=Path)
    p.add_argument('archive',type=Path)
    p.add_argument('manifest',type=Path)
    args=p.parse_args()
    args.manifest.write_bytes(json.dumps(pack(args.binary,args.archive),indent=2).encode()+b'\n')
