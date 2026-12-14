// SPDX-License-Identifier: GPL-2.0
#include "exec_witness.h"

#define SEC(name) __attribute__((section(name), used))
#define UINT_FIELD(name, value) int (*name)[value]
#define TYPE_FIELD(name, value) value *name
#define INLINE static inline __attribute__((always_inline))
#define CORE_READ(dst, object, member) \
	bpf_probe_read_kernel(dst, sizeof(*(dst)), \
			      __builtin_preserve_access_index(&(object)->member))
#define CORE_FIELD_OFFSET(type, member) \
	__builtin_preserve_field_info(((type *)0)->member, 0)

/* Linux BPF UAPI map types and helper IDs. */
enum {
	BPF_MAP_TYPE_HASH = 1,
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_RINGBUF = 27,
};

static void *(* const bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static u64 (* const bpf_get_current_pid_tgid)(void) = (void *)14;
static long (* const bpf_probe_read_kernel)(void *, u32, const void *) = (void *)113;
static u64 (* const bpf_ktime_get_boot_ns)(void) = (void *)125;
static long (* const bpf_seq_write)(struct seq_file *, const void *, u32) = (void *)127;
static void *(* const bpf_ringbuf_reserve)(void *, u64, u64) = (void *)131;
static void (* const bpf_ringbuf_submit)(void *, u64) = (void *)132;

struct {
	UINT_FIELD(type, BPF_MAP_TYPE_HASH);
	UINT_FIELD(max_entries, 64);
	TYPE_FIELD(key, u32);
	TYPE_FIELD(value, struct exec_watch_entry);
} exec_watch SEC(".maps");

struct {
	UINT_FIELD(type, BPF_MAP_TYPE_RINGBUF);
	UINT_FIELD(max_entries, 64 * 1024);
} exec_events SEC(".maps");

struct {
	UINT_FIELD(type, BPF_MAP_TYPE_ARRAY);
	UINT_FIELD(max_entries, 1);
	TYPE_FIELD(key, u32);
	TYPE_FIELD(value, struct iter_selection);
} iter_target SEC(".maps");

INLINE int group_birth(const struct task_struct *task, u32 tgid, u64 *birth)
{
	struct task_struct *leader;
	s32 pid;
	s32 task_tgid;
	s32 leader_pid;

	if (!task || CORE_READ(&pid, task, pid) || (u32)pid != tgid ||
	    CORE_READ(&task_tgid, task, tgid) || (u32)task_tgid != tgid ||
	    CORE_READ(&leader, task, group_leader) || !leader ||
	    CORE_READ(&leader_pid, leader, pid) || (u32)leader_pid != tgid ||
	    CORE_READ(birth, leader, start_boottime) || !*birth)
		return -1;
	return 0;
}

struct file_identity {
	u64 inode;
	u64 mount_id_unique;
	u32 device;
	u32 mnt_flags;
};

INLINE int read_file_identity(const struct file *file, struct file_identity *identity)
{
	struct inode *inode;
	struct super_block *superblock;
	struct vfsmount *vfsmount;
	struct mount *mount;
	unsigned long ino;

	if (!file || CORE_READ(&inode, file, f_inode) || !inode ||
	    CORE_READ(&ino, inode, i_ino) ||
	    CORE_READ(&superblock, inode, i_sb) || !superblock ||
	    CORE_READ(&identity->device, superblock, s_dev) ||
	    CORE_READ(&vfsmount, file, f_path.mnt) || !vfsmount)
		return -1;

	/* real_mount() recovers the containing object from its embedded mount. */
	mount = (void *)((char *)vfsmount - CORE_FIELD_OFFSET(struct mount, mnt));
	if (CORE_READ(&identity->mount_id_unique, mount, mnt_id_unique) ||
	    !identity->mount_id_unique ||
	    CORE_READ(&identity->mnt_flags, vfsmount, mnt_flags))
		return -1;

	identity->inode = ino;
	return 0;
}

/* The typed tracepoint supplies task, old PID, and bprm in that order. */
SEC("tp_btf/sched_process_exec")
int observe_exec(u64 *ctx)
{
	struct exec_watch_entry *watch;
	struct linux_binprm *bprm;
	struct task_struct *task;
	struct file *file;
	struct exec_event *event;
	struct file_identity identity;
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tgid = pid_tgid >> 32;
	s32 old_tid;
	u64 birth;
	u64 ordinal;

	watch = bpf_map_lookup_elem(&exec_watch, &tgid);
	if (!watch)
		return 0;

	task = (void *)ctx[0];
	old_tid = (s32)ctx[1];
	bprm = (void *)ctx[2];

	/* A successful exec by any former thread has already acquired the
	 * leader's PID and birth time. The tracepoint retains its old host TID.
	 */
	if ((u32)pid_tgid != tgid || group_birth(task, tgid, &birth) ||
	    birth != watch->start_boottime_ns)
		goto mismatch;

	ordinal = __sync_fetch_and_add(&watch->ordinal, 1) + 1;
	if (!ordinal || old_tid <= 0 || !bprm || CORE_READ(&file, bprm, file) ||
	    read_file_identity(file, &identity))
		goto mismatch;

	event = bpf_ringbuf_reserve(&exec_events, sizeof(*event), 0);
	if (!event) {
		__sync_fetch_and_add(&watch->drops, 1);
		return 0;
	}

	event->ordinal = ordinal;
	event->time_boottime_ns = bpf_ktime_get_boot_ns();
	event->start_boottime_ns = birth;
	event->inode = identity.inode;
	event->tgid = tgid;
	event->old_tid = (u32)old_tid;
	event->device = identity.device;
	event->mnt_flags = identity.mnt_flags;
	event->mount_id_unique = identity.mount_id_unique;
	bpf_ringbuf_submit(event, 0);
	return 0;

mismatch:
	__sync_fetch_and_add(&watch->mismatches, 1);
	return 0;
}

SEC("iter/task")
int read_birth(struct bpf_iter__task *ctx)
{
	struct task_birth sample = {};
	struct iter_selection *selection;
	u32 key = 0;

	selection = bpf_map_lookup_elem(&iter_target, &key);
	if (!selection || !selection->tgid)
		return 0;

	sample.tgid = selection->tgid;
	if (group_birth(ctx->task, sample.tgid, &sample.start_boottime_ns))
		return 0;

	bpf_seq_write(ctx->meta->seq, &sample, sizeof(sample));
	return 0;
}

SEC("iter/task_file")
int read_file(struct bpf_iter__task_file *ctx)
{
	struct file_sample sample = {};
	struct file_identity identity;
	struct iter_selection *selection;
	u32 reader_tgid = bpf_get_current_pid_tgid() >> 32;
	u32 key = 0;

	selection = bpf_map_lookup_elem(&iter_target, &key);
	if (!selection || selection->tgid != reader_tgid || selection->fd != ctx->fd)
		return 0;

	sample.tgid = reader_tgid;
	sample.fd = ctx->fd;
	if (group_birth(ctx->task, sample.tgid, &sample.start_boottime_ns) ||
	    read_file_identity(ctx->file, &identity))
		return 0;

	sample.inode = identity.inode;
	sample.device = identity.device;
	sample.mount_id_unique = identity.mount_id_unique;
	bpf_seq_write(ctx->meta->seq, &sample, sizeof(sample));
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
