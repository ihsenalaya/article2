"""Single synthetic CUDA driver API arithmetic test. No network or model."""
import ctypes as C, json
from hashlib import sha256
lib=C.CDLL("libcuda.so.1")
v=C.c_int
vp=C.c_void_p
p=C.byref
def call(n,*a):
 s=getattr(lib,n)(*a)
 if s:
  m=C.c_char_p()
  lib.cuGetErrorName(s,p(m))
  raise RuntimeError(n+' '+str(s)+' '+str(m.value))
ptx=b""".version 8.0
.target sm_90
.address_size 64
.visible .entry rg_square_plus_7(.param .u64 dst) {
 .reg .b64 %rd<5>;
 .reg .b32 %r<4>;
 ld.param.u64 %rd1,[dst];
 mov.u32 %r1,%tid.x;
 mul.wide.u32 %rd2,%r1,4;
 add.u64 %rd3,%rd1,%rd2;
 mad.lo.u32 %r2,%r1,%r1,7;
 st.global.u32 [%rd3],%r2;
 ret;
}
"""
call('cuInit',0)
version=v();cnt=v();dev=v();name=C.create_string_buffer(128)
call('cuDriverGetVersion',p(version));call('cuDeviceGetCount',p(cnt))
if cnt.value!=1: raise RuntimeError('GPU count')
call('cuDeviceGet',p(dev),0);call('cuDeviceGetName',name,128,dev)
if name.value!=b'NVIDIA H100 NVL':raise RuntimeError('GPU type')
context=vp();call('cuDevicePrimaryCtxRetain',p(context),dev)
try:
 call('cuCtxSetCurrent',context)
 module=vp();func=vp();buf=C.c_uint64()
 call('cuModuleLoadData',p(module),C.c_char_p(ptx))
 try:
  call('cuModuleGetFunction',p(func),module,C.c_char_p(b'rg_square_plus_7'))
  result=(C.c_uint32*256)()
  call('cuMemAlloc_v2',p(buf),C.c_size_t(C.sizeof(result)))
  try:
   args=(vp*1)(C.cast(p(buf),vp))
   call('cuLaunchKernel',func,1,1,1,256,1,1,0,vp(),args,vp())
   call('cuCtxSynchronize')
   call('cuMemcpyDtoH_v2',result,buf,C.c_size_t(C.sizeof(result)))
   count=sum(y==i*i+7 for i,y in enumerate(result))
   print(json.dumps(dict(gpu=name.value.decode(),count=cnt.value,driver_api=version.value,matched=count,expected=256,kernel_sha256=sha256(ptx).hexdigest(),output_sha256=sha256(bytes(result)).hexdigest(),synchronized=True)))
   if count!=256:raise RuntimeError('mismatch')
  finally:call('cuMemFree_v2',buf)
 finally:call('cuModuleUnload',module)
finally:
 call('cuCtxSetCurrent',vp());call('cuDevicePrimaryCtxRelease_v2',dev)
