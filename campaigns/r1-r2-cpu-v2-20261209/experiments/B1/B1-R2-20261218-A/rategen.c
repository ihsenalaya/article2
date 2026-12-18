/* B1 load generator. Static. Usage: rategen <target|-> <rate per second, 0 = no limit> <seconds> <processes> [wait]
 * With `wait` the generator blocks (no system call that opens a file) until it receives SIGUSR1: the load is then triggered from outside the cgroup of the Pod.
 * Every process opens the target and closes it in a loop (target "-": the same loop and the same pacing, no open). The rate is shared by the processes.
 * Pacing: a batch of opens every millisecond (rate/1000/processes, at least one), the deadline is monotonic. One JSON line is printed at the end:
 *   {"rategen":1,"attempted":N,"failed":N,"rate":R,"seconds":S,"processes":P,"elapsed_ns":T,"first_errno":E}
 * Each process also writes its own line to stderr: {"proc":i,"pid":P,"attempted":N,"failed":N}. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
struct tally{unsigned long long attempted,failed;int first_errno;};
static unsigned long long now_ns(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (unsigned long long)t.tv_sec*1000000000ULL+t.tv_nsec;}
static void work(const char*target,long rate,long seconds,int procs,struct tally*t){
    int opens=strcmp(target,"-")!=0;
    unsigned long long end=now_ns()+(unsigned long long)seconds*1000000000ULL,next=now_ns();
    long batch=0;
    if(rate>0){batch=rate/1000/procs;if(batch<1)batch=1;}
    while(now_ns()<end){
        long n=rate>0?batch:1000;
        for(long i=0;i<n;i++){
            t->attempted++;
            if(opens){int fd=open(target,O_RDONLY|O_CLOEXEC);if(fd<0){t->failed++;if(!t->first_errno)t->first_errno=errno;}else close(fd);}
        }
        if(rate>0){
            next+=(unsigned long long)((double)batch*1e9*procs/(double)rate);
            unsigned long long cur=now_ns();
            if(next>cur){struct timespec s={(time_t)((next-cur)/1000000000ULL),(long)((next-cur)%1000000000ULL)};nanosleep(&s,NULL);}
        }
    }
}
int main(int argc,char**argv){
    if(argc!=5&&argc!=6){fprintf(stderr,"usage: rategen <target|-> <rate|0> <seconds> <processes> [wait]\n");return 2;}
    int wait_signal=argc==6&&strcmp(argv[5],"wait")==0;
    if(argc==6&&!wait_signal){fprintf(stderr,"invalid argument\n");return 2;}
    const char*target=argv[1];long rate=atol(argv[2]),seconds=atol(argv[3]);int procs=atoi(argv[4]);
    if(rate<0||seconds<=0||procs<1||procs>64){fprintf(stderr,"invalid argument\n");return 2;}
    if(wait_signal){sigset_t set;sigemptyset(&set);sigaddset(&set,SIGUSR1);sigprocmask(SIG_BLOCK,&set,NULL);int sig;fprintf(stderr,"{\"rategen_waiting\":1,\"pid\":%d}\n",(int)getpid());sigwait(&set,&sig);}
    struct tally*shared=mmap(NULL,sizeof(struct tally)*procs,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    if(shared==MAP_FAILED)return 3;
    unsigned long long t0=now_ns();
    for(int i=0;i<procs;i++){
        pid_t p=fork();
        if(p<0)return 3;
        if(p==0){work(target,rate,seconds,procs,&shared[i]);fprintf(stderr,"{\"proc\":%d,\"pid\":%d,\"attempted\":%llu,\"failed\":%llu}\n",i,(int)getpid(),shared[i].attempted,shared[i].failed);_exit(0);}
    }
    int bad=0;for(int i=0;i<procs;i++){int st;wait(&st);if(!WIFEXITED(st)||WEXITSTATUS(st))bad=1;}
    unsigned long long a=0,f=0;int e=0;for(int i=0;i<procs;i++){a+=shared[i].attempted;f+=shared[i].failed;if(!e)e=shared[i].first_errno;}
    printf("{\"rategen\":1,\"attempted\":%llu,\"failed\":%llu,\"rate\":%ld,\"seconds\":%ld,\"processes\":%d,\"elapsed_ns\":%llu,\"first_errno\":%d}\n",a,f,rate,seconds,procs,now_ns()-t0,e);
    return bad;
}
