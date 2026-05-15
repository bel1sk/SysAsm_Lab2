#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/moduleparam.h>
#include <linux/atomic.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Student NSTU");
MODULE_DESCRIPTION("Lab 2: Hooking via Kprobes");

static int target_pid = 0;
module_param(target_pid, int, 0644);

static atomic_t syscall_counter = ATOMIC_INIT(0);

static struct kprobe kp = {
    .symbol_name = "__x64_sys_openat",
};

static int handler_pre(struct kprobe *p, struct pt_regs *regs) {
    struct pt_regs *user_regs = (struct pt_regs *)regs->di;
    char buf[256];
    char __user *filename = (char __user *)user_regs->si;
    int flags = (int)user_regs->dx;
    long copied;

    atomic_inc(&syscall_counter);

    if (target_pid != 0 && current->pid != target_pid) {
        return 0; 
    }

    copied = strncpy_from_user(buf, filename, sizeof(buf));
    if (copied > 0) {
        printk(KERN_INFO "LAB2_HOOK: [PID: %d] Process: %s opened file: %s | Flags: %d\n",
               current->pid, current->comm, buf, flags);
    }
    return 0;
}

static int __init lab2_init(void) {
    kp.pre_handler = handler_pre;
    
    if (register_kprobe(&kp) < 0) {
        return -1;
    }

    if (target_pid == 0) {
        printk(KERN_INFO "LAB2: Module loaded. Monitoring ALL processes.\n");
    } else {
        printk(KERN_INFO "LAB2: Module loaded. Monitoring ONLY PID: %d\n", target_pid);
    }
    return 0;
}

static void __exit lab2_exit(void) {
    unregister_kprobe(&kp);
    printk(KERN_INFO "LAB2: Module unloaded. System restored.\n");
    printk(KERN_INFO "LAB2: Total 'openat' calls intercepted: %d\n", atomic_read(&syscall_counter));
}

module_init(lab2_init);
module_exit(lab2_exit);