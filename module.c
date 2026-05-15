#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/syscalls.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Student NSTU");
MODULE_DESCRIPTION("Lab 2: Modern Syscall Hooking with Flags");

unsigned long **sys_call_table;
typedef asmlinkage long (*sys_call_ptr_t)(const struct pt_regs *);
sys_call_ptr_t original_sys_openat;

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
kallsyms_lookup_name_t get_kallsyms_lookup_name(void) {
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    unsigned long addr;
    if (register_kprobe(&kp) < 0) return NULL;
    addr = (unsigned long)kp.addr;
    unregister_kprobe(&kp);
    return (kallsyms_lookup_name_t)addr;
}

asmlinkage long hook_sys_openat(const struct pt_regs *regs) {
    char buf[256];
    char __user *filename = (char __user *)regs->si;
    int flags = (int)regs->dx;
    
    long copied = strncpy_from_user(buf, filename, sizeof(buf));
    if (copied > 0) {
        printk(KERN_INFO "LAB2_HOOK: [PID: %d] Process: %s opened file: %s | Flags: %d\n", 
               current->pid, current->comm, buf, flags);
    }
    return original_sys_openat(regs);
}

static inline void write_cr0_forced(unsigned long val) {
    unsigned long __force_order;
    asm volatile("mov %0, %%cr0" : "+r"(val), "=m"(__force_order));
}

static inline void unprotect_memory(void) {
    write_cr0_forced(read_cr0() & ~0x10000);
}

static inline void protect_memory(void) {
    write_cr0_forced(read_cr0() | 0x10000);
}

static int __init lab2_init(void) {
    kallsyms_lookup_name_t kln = get_kallsyms_lookup_name();
    if (!kln) return -1;

    sys_call_table = (unsigned long **)kln("sys_call_table");
    if (!sys_call_table) return -1;

    original_sys_openat = (sys_call_ptr_t)sys_call_table[__NR_openat];
    
    unprotect_memory();
    sys_call_table[__NR_openat] = (unsigned long *)hook_sys_openat;
    protect_memory();

    printk(KERN_INFO "LAB2: Module loaded. Hook installed\n");
    return 0;
}

static void __exit lab2_exit(void) {
    if (!sys_call_table) return;

    unprotect_memory();
    sys_call_table[__NR_openat] = (unsigned long *)original_sys_openat;
    protect_memory();
    
    printk(KERN_INFO "LAB2: Module unloaded. System restored\n");
}

module_init(lab2_init);
module_exit(lab2_exit);