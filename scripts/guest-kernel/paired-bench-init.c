// SPDX-License-Identifier: AGPL-3.0-only
// Disposable direct-boot PID1; never builds into a shipping guest.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CPU_ITERS UINT64_C(100000000)
#define MEMORY_BYTES (64U * 1024U * 1024U)
#define DISK_BYTES (32U * 1024U * 1024U)
#define BLOCK_BYTES (1024U * 1024U)
#define HTTP_COUNT 128U
#define HTTP_BYTES 4096U

enum failure_phase {
    PH_STARTUP, PH_CPU, PH_MEMORY, PH_DISK_WRITE, PH_DISK_READ,
    PH_HTTP_SETUP, PH_HTTP_TRANSFER, PH_RESULT
};
static enum failure_phase current_phase = PH_STARTUP;
static void fail(void) {
    // Only fixed stage names: no contents, paths, credentials or errno text.
    static const char *const markers[] = {
        "IRONCELL_BENCH_FAILED v1 startup\n",
        "IRONCELL_BENCH_FAILED v1 cpu\n",
        "IRONCELL_BENCH_FAILED v1 memory\n",
        "IRONCELL_BENCH_FAILED v1 disk-write\n",
        "IRONCELL_BENCH_FAILED v1 disk-read\n",
        "IRONCELL_BENCH_FAILED v1 http-setup\n",
        "IRONCELL_BENCH_FAILED v1 http-transfer\n",
        "IRONCELL_BENCH_FAILED v1 result\n"
    };
    const char *marker = markers[current_phase];
    ssize_t emitted = write(STDOUT_FILENO, marker, strlen(marker));
    (void)emitted;
    for (;;) pause();
}
static void check(int ok) { if (!ok) fail(); }
static uint64_t now_ns(void) {
    struct timespec t;
    check(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}
static uint64_t elapsed(uint64_t a) {
    uint64_t b = now_ns();
    check(b > a);
    return b - a;
}
static uint64_t cpu_work(uint64_t n) {
    uint64_t x = UINT64_C(0x9e3779b97f4a7c15);
    for (uint64_t i=0; i<n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
    }
    return x;
}
static uint64_t memory_work(uint64_t *checksum) {
    uint64_t a=now_ns();
    volatile unsigned char *p=mmap(NULL,MEMORY_BYTES,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    check(p!=MAP_FAILED);
    for (size_t i=0;i<MEMORY_BYTES;i+=64) p[i]=(unsigned char)((i/64)&255);
    uint64_t sum=0;
    for (unsigned pass=0;pass<4;pass++)
        for (size_t i=0;i<MEMORY_BYTES;i+=64) sum+=p[i];
    check(munmap((void *)p,MEMORY_BYTES)==0);
    *checksum=sum;
    return elapsed(a);
}
static int full_write(int fd,const void *ptr,size_t n) {
    const unsigned char *p=ptr;
    while(n) {
        ssize_t got=write(fd,p,n);
        if(got<0 && errno==EINTR) continue;
        if(got<=0) return 0;
        p+=(size_t)got; n-=(size_t)got;
    }
    return 1;
}
static int full_read(int fd,void *ptr,size_t n) {
    unsigned char *p=ptr;
    while(n) {
        ssize_t got=read(fd,p,n);
        if(got<0 && errno==EINTR) continue;
        if(got<=0) return 0;
        p+=(size_t)got; n-=(size_t)got;
    }
    return 1;
}
static void disk_work(uint64_t *write_ns,uint64_t *read_ns) {
    current_phase=PH_DISK_WRITE;
    unsigned char *buf=malloc(BLOCK_BYTES), *out=malloc(BLOCK_BYTES);
    check(buf && out);
    // Fixed synthetic deterministic content, no actual workload data.
    for(size_t i=0;i<BLOCK_BYTES;i++) buf[i]=(unsigned char)((i*131U+(i/257U))&255U);
    int fd=open("/ironcell-bench-io",O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    check(fd>=0);
    uint64_t a=now_ns();
    for(unsigned i=0;i<DISK_BYTES/BLOCK_BYTES;i++) check(full_write(fd,buf,BLOCK_BYTES));
    check(fdatasync(fd)==0);
    *write_ns=elapsed(a);
    current_phase=PH_DISK_READ;
    // Advisory only; host/VMM cache conditions remain uncontrolled.
    check(posix_fadvise(fd,0,DISK_BYTES,POSIX_FADV_DONTNEED)==0);
    check(lseek(fd,0,SEEK_SET)==0);
    a=now_ns();
    for(unsigned i=0;i<DISK_BYTES/BLOCK_BYTES;i++)
        check(full_read(fd,out,BLOCK_BYTES) && memcmp(buf,out,BLOCK_BYTES)==0);
    *read_ns=elapsed(a);
    check(close(fd)==0 && unlink("/ironcell-bench-io")==0);
    free(buf);free(out);
}
static int timed_socket(void) {
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0) return -1;
    struct timeval limit={.tv_sec=3,.tv_usec=0};
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&limit,sizeof(limit)) ||
       setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&limit,sizeof(limit))) {
        close(fd);return -1;
    }
    return fd;
}
static uint64_t http_work(void) {
    current_phase=PH_HTTP_SETUP;
    static const char request[]="GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    static const char header[]="HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n";
    unsigned char body[HTTP_BYTES];
    for(size_t i=0;i<sizeof(body);i++) body[i]=(unsigned char)('a'+(i%26));
    int listener=timed_socket();
    check(listener>=0);
    struct ifreq iface;
    memset(&iface,0,sizeof(iface)); strcpy(iface.ifr_name,"lo");
    check(ioctl(listener,SIOCGIFFLAGS,&iface)==0);
    iface.ifr_flags|=IFF_UP;
    check(ioctl(listener,SIOCSIFFLAGS,&iface)==0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=0,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    check(bind(listener,(struct sockaddr *)&addr,sizeof(addr))==0);
    socklen_t len=sizeof(addr);
    check(getsockname(listener,(struct sockaddr *)&addr,&len)==0 && listen(listener,8)==0);
    check(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
    current_phase=PH_HTTP_TRANSFER;
    pid_t child=fork();
    check(child>=0);
    if(child==0) {
        for(unsigned i=0;i<HTTP_COUNT;i++) {
            int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC);
            char got[sizeof(request)-1];
            if(fd<0 || !full_read(fd,got,sizeof(got)) || memcmp(got,request,sizeof(got)) ||
               !full_write(fd,header,sizeof(header)-1) || !full_write(fd,body,sizeof(body)) || close(fd)!=0)
                _exit(1);
        }
        close(listener);_exit(0);
    }
    check(close(listener)==0);
    uint64_t a=now_ns();
    for(unsigned i=0;i<HTTP_COUNT;i++) {
        int fd=timed_socket();
        char got_header[sizeof(header)-1];
        unsigned char got_body[HTTP_BYTES];
        check(fd>=0 && connect(fd,(struct sockaddr *)&addr,sizeof(addr))==0 &&
              full_write(fd,request,sizeof(request)-1) &&
              full_read(fd,got_header,sizeof(got_header)) && memcmp(got_header,header,sizeof(got_header))==0 &&
              full_read(fd,got_body,sizeof(got_body)) && memcmp(got_body,body,sizeof(body))==0 && close(fd)==0);
    }
    int status;
    check(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    return elapsed(a);
}
int main(int argc,char **argv) {
    // Refuse to run the benchmark on a real host or an ordinary container.
    // The tiny deterministic self-test is the only non-PID1 entry point.
    if(argc==2 && strcmp(argv[1],"--selftest")==0) {
        printf("%016" PRIx64 "\n",cpu_work(1024));return 0;
    }
    if(argc!=1 || getpid()!=1) return 2;
    struct utsname identity;
    check(uname(&identity)==0);
    check(printf("IRONCELL_BENCH_READY v1 %s\n",identity.release)>0 && fflush(stdout)==0);
    current_phase=PH_CPU;
    uint64_t start=now_ns();
    uint64_t cpu=cpu_work(CPU_ITERS);
    __asm__ __volatile__("" : "+r"(cpu) :: "memory");
    uint64_t cpu_ns=elapsed(start), memory_sum=0;
    current_phase=PH_MEMORY;
    uint64_t memory_ns=memory_work(&memory_sum), disk_write_ns=0,disk_read_ns=0;
    disk_work(&disk_write_ns,&disk_read_ns);
    uint64_t http_ns=http_work();
    current_phase=PH_RESULT;
    check(printf("IRONCELL_BENCH_RESULT v1 %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
                 " %016" PRIx64 " %" PRIu64 "\n",
                 cpu_ns,memory_ns,disk_write_ns,disk_read_ns,http_ns,cpu,memory_sum)>0 && fflush(stdout)==0);
    // Parent VMM owns shutdown. Never panic/reboot or perform any host action.
    for (;;) pause();
}
