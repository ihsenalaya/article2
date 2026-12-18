set -eu
mount --make-rprivate /
mount --bind fs fs
for j in null urandom random; do mount --bind "/dev/$j" "fs/dev/$j"; done
mount --bind case9.py fs/work/check.py
mount -o remount,bind,ro fs
mount -t proc proc fs/proc -o ro,nosuid,nodev,noexec
mount -t tmpfs -o size=32m,nosuid,nodev tmpfs fs/tmp
for mode in original gemm readline inproc combined; do
 args=()
 case "$mode" in
 gemm)args=(VLLM_USE_DEEP_GEMM=0);;
 readline)args=(INPUTRC=/dev/null);;
 inproc)args=(VLLM_ENABLE_V1_MULTIPROCESSING=0);;
 combined)args=(INPUTRC=/dev/null VLLM_USE_DEEP_GEMM=0 VLLM_ENABLE_V1_MULTIPROCESSING=0);;
 esac
 env -i HOME=/tmp LANG=C.UTF-8 PATH=/usr/local/nvidia/bin:/usr/local/cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin CUDA_HOME=/usr/local/cuda VLLM_CONFIDENTIAL_COMPUTE=1 VLLM_WORKER_MULTIPROC_METHOD=spawn "${args[@]}" /usr/bin/strace -f -qq -e trace=openat,execve -o "$mode.trace" /usr/sbin/chroot fs /usr/bin/python3.12 -IB /work/check.py > "$mode.results"
 echo "$mode"; cat "$mode.results"
 grep -E '(/etc/inputrc|/s?bin/ip"|/nvcc")' "$mode.trace" |cut -c1-172 || true
done
