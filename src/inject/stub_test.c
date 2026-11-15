#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifdef __x86_64__
#include <asm/prctl.h>
#define WINCALL __attribute__((ms_abi))
#else
#include <asm/ldt.h>
#define WINCALL __attribute__((stdcall))
#endif

static _Atomic unsigned calls;
static _Thread_local unsigned char teb[256];
static unsigned char *data;
static uintptr_t (WINCALL *entry)(void);

static uintptr_t WINCALL load(const uint16_t *path) {
    assert(path[0] == 'Z');
    atomic_fetch_add(&calls, 1);
    usleep(20000);
#ifdef __x86_64__
    *(uint32_t *)(teb + 0x68) = 123;
#else
    *(uint32_t *)(teb + 0x34) = 123;
#endif
    return 0x76543210;
}

static void *run(void *unused) {
    (void)unused;
#ifdef __x86_64__
    assert(syscall(SYS_arch_prctl, ARCH_SET_GS, teb) == 0);
    unsigned offset = 0x68;
#else
    struct user_desc desc = {0};
    desc.entry_number = -1;
    desc.base_addr = (unsigned)teb;
    desc.limit = 0xfffff;
    desc.seg_32bit = 1;
    desc.limit_in_pages = 1;
    desc.useable = 1;
    assert(syscall(SYS_set_thread_area, &desc) == 0);
    unsigned short selector = (desc.entry_number << 3) | 3;
    __asm__ volatile("mov %0, %%fs" : : "r"(selector));
    unsigned offset = 0x34;
#endif
    *(uint32_t *)(teb + offset) = 456;
    for (int i = 0; i < 100; ++i) {
        assert(entry() == 0x12345678);
        assert(*(uint32_t *)(teb + offset) == 456);
    }
    return NULL;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    void *code = mmap((void *)0x10000000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    data = mmap((void *)0x20000000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    unsigned char *original = mmap((void *)0x30000000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    assert(code != MAP_FAILED && data != MAP_FAILED && original != MAP_FAILED);
    int fd = open(argv[1], O_RDONLY);
    assert(fd >= 0 && read(fd, code, 4096) > 0);
    close(fd);
    const unsigned char return_code[] = {0xb8, 0x78, 0x56, 0x34, 0x12, 0xc3};
    memcpy(original, return_code, sizeof(return_code));
    *(uintptr_t *)(data + 8) = (uintptr_t)load;
    *(uintptr_t *)(data + 16) = (uintptr_t)original;
    *(uint16_t *)(data + 32) = 'Z';
    assert(mprotect(code, 4096, PROT_READ | PROT_EXEC) == 0);
    assert(mprotect(original, 4096, PROT_READ | PROT_EXEC) == 0);
    entry = code;
    pthread_t threads[8];
    for (int i = 0; i < 8; ++i) assert(pthread_create(&threads[i], NULL, run, NULL) == 0);
    for (int i = 0; i < 8; ++i) assert(pthread_join(threads[i], NULL) == 0);
    assert(calls == 1 && *(uint32_t *)data == 2);
    assert(*(uintptr_t *)(data + 24) == 0x76543210);
    assert(*(uint32_t *)(data + 4) == 123);
    puts("loader called once; original function and thread state preserved");
}
