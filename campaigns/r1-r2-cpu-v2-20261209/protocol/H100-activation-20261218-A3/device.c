/* No model, network egress or CUDA calls. One controlled open per fresh Pod. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
static long long mono(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) _exit(70);
    return 1000000000LL*t.tv_sec+t.tv_nsec;
}
int main(void) {
    alarm(240);
    const char *path="/dev/nvidia0";
    struct stat dev;
    if (stat(path,&dev) || !S_ISCHR(dev.st_mode) || major(dev.st_rdev)!=195 || minor(dev.st_rdev)!=0) return 65;
    int sock=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_un a={.sun_family=AF_UNIX};
    strcpy(a.sun_path,"/run/rg-control/device.sock");
    if (sock<0 || connect(sock,(void*)&a,sizeof(a))) return 66;
    struct ucred u={0};
    socklen_t len=sizeof(u);
    if (getsockopt(sock,SOL_SOCKET,SO_PEERCRED,&u,&len) || u.uid!=0) return 67;
    if (write(sock,"DEVICE_OPEN\n",12)!=12) return 68;
    char c=0;
    if (read(sock,&c,1)!=1 || c!='G') return 69;
    long long t=mono();
    errno=0;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    int err=errno;
    long long end=mono();
    if (fd>=0) close(fd);
    char msg[256];
    int n=snprintf(msg,sizeof(msg),"{\"fd\":%d,\"errno\":%d,\"begin\":%lld,\"end\":%lld,\"major\":195,\"minor\":0}\n",fd,err,t,end);
    write(1,msg,n);
    if (write(sock,msg,n)!=n) return 71;
    if(read(sock,&c,1)!=1||c!='X') return 72;
    return 0;
}
