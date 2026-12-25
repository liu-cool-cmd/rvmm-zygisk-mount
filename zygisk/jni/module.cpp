#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zygisk.hpp"

#define ARR_LEN(a) (sizeof(a) / (sizeof((a)[0])))
#define LOGD(fmt, ...) \
    __android_log_print(ANDROID_LOG_DEBUG, "rvmm-zygisk-mount", "[%d] " fmt, __LINE__, ##__VA_ARGS__)
#define LOGW(fmt, ...) \
    __android_log_print(ANDROID_LOG_WARN, "rvmm-zygisk-mount", "[%d] " fmt, __LINE__, ##__VA_ARGS__)

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

enum : uint8_t {
    CMD_DONE = 0,
    CMD_UNSHARE = 1,
};

enum class NsState {
    Isolated,
    SharedWithParent,
    Error,
};

static bool writeFull(int fd, const void* buf, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, p + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        sent += static_cast<size_t>(w);
    }
    return true;
}

static bool readFull(int fd, void* buf, size_t len) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, p + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

static bool sendProcInfo(int fd, const char* proc) {
    pid_t pid = getpid();
    size_t len = strlen(proc);
    if (unlikely(len == 0 || len >= UINT8_MAX)) return false;

    uint8_t proc_len = static_cast<uint8_t>(len);
    if (unlikely(!writeFull(fd, &pid, sizeof(pid)))) {
        LOGD("ERROR write pid: %s", strerror(errno));
        return false;
    }
    if (unlikely(!writeFull(fd, &proc_len, sizeof(proc_len)))) {
        LOGD("ERROR write proc_len: %s", strerror(errno));
        return false;
    }
    if (unlikely(!writeFull(fd, proc, proc_len))) {
        LOGD("ERROR write proc: %s", strerror(errno));
        return false;
    }

    return true;
}

static bool isolateMountNs() {
    if (unlikely(unshare(CLONE_NEWNS) != 0)) {
        LOGD("ERROR unshare(CLONE_NEWNS): %s", strerror(errno));
        return false;
    }
    if (unlikely(mount(nullptr, "/", nullptr, MS_REC | MS_SLAVE, nullptr) != 0)) {
        LOGD("ERROR remount / MS_SLAVE: %s", strerror(errno));
        return false;
    }
    return true;
}

class RVMMZygiskMount : public zygisk::ModuleBase {
   public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        this->api = api;
        this->env = env;
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs* args) override {
        (void)args;
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        if (unlikely(args->nice_name == nullptr)) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        const char* proc = env->GetStringUTFChars(args->nice_name, NULL);
        if (unlikely(proc == nullptr)) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        int fd = api->connectCompanion();
        if (fd >= 0 && sendProcInfo(fd, proc)) {
            uint8_t cmd = CMD_DONE;
            while (readFull(fd, &cmd, sizeof(cmd))) {
                if (cmd == CMD_UNSHARE) {
                    uint8_t ack = isolateMountNs() ? 1 : 0;
                    if (!writeFull(fd, &ack, sizeof(ack)) || ack == 0) break;
                } else {
                    break;
                }
            }
        }

        if (fd >= 0) close(fd);
        env->ReleaseStringUTFChars(args->nice_name, proc);
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

   private:
    zygisk::Api* api;
    JNIEnv* env;
};

static bool getMountSrcDst(const char* procs_map, const char* proc, uint8_t proc_len, const char** src, const char** dst) {
    size_t i = 0;
    uint8_t tplen;
    while ((tplen = procs_map[i])) {
        const char* tpptr = procs_map + i + sizeof(tplen);

        if (tplen != proc_len || memcmp(tpptr, proc, tplen) != 0) {
            uint8_t _len = tplen;
            for (size_t j = 0; j < 3; j++) {
                i += sizeof(_len) + _len + 1;
                _len = procs_map[i];
            }
            continue;
        }

        *src = tpptr + tplen + 2 * sizeof(uint8_t);
        uint8_t src_len = *(uint8_t*)(tpptr + tplen + sizeof(uint8_t));
        *dst = *src + src_len + 2 * sizeof(uint8_t);

        return true;
    }
    return false;
}

static char* readFileToNullStr(const char* path) {
    char* buf = nullptr;
    off_t size_read = 0;

    int fd = open(path, O_RDONLY);
    if (unlikely(fd == -1)) {
        // LOGD("ERROR open(%s): %s", path, strerror(errno));
        goto defer;
    }

    struct stat st;
    if (unlikely(fstat(fd, &st) == -1)) {
        LOGD("ERROR fstat(%s): %s", path, strerror(errno));
        goto defer;
    }
    if (unlikely(st.st_size <= 0)) {
        LOGD("ERROR size=%d", (int)st.st_size);
        goto defer;
    }

    buf = (char*)malloc(st.st_size + 1);
    while (size_read < st.st_size) {
        ssize_t ret = read(fd, buf + size_read, st.st_size - size_read);
        if (unlikely(ret < 0)) {
            LOGD("ERROR read(%s): %s", path, strerror(errno));
            free(buf);
            buf = nullptr;
            goto defer;
        } else {
            size_read += ret;
        }
    }
    buf[st.st_size] = 0;

defer:
    close(fd);
    return buf;
}

static pid_t getParentPid(pid_t pid) {
    char status_path[64];
    snprintf(status_path, ARR_LEN(status_path), "/proc/%d/status", pid);

    FILE* fp = fopen(status_path, "r");
    if (unlikely(fp == nullptr)) {
        LOGD("ERROR fopen(%s): %s", status_path, strerror(errno));
        return -1;
    }

    pid_t ppid = -1;
    char line[128];
    while (fgets(line, sizeof(line), fp) != nullptr) {
        if (strncmp(line, "PPid:", 5) == 0) {
            char* end = nullptr;
            long val = strtol(line + 5, &end, 10);
            if (end != line + 5 && val > 0) ppid = static_cast<pid_t>(val);
            break;
        }
    }
    fclose(fp);
    return ppid;
}

static NsState checkMountNsIsolation(pid_t pid) {
    pid_t ppid = getParentPid(pid);
    if (unlikely(ppid <= 1 || ppid == pid)) {
        LOGD("ERROR invalid ppid=%d for pid=%d", ppid, pid);
        return NsState::Error;
    }

    char child_ns[64], parent_ns[64];
    snprintf(child_ns, ARR_LEN(child_ns), "/proc/%d/ns/mnt", pid);
    snprintf(parent_ns, ARR_LEN(parent_ns), "/proc/%d/ns/mnt", ppid);

    struct stat child_st{}, parent_st{};
    if (unlikely(stat(child_ns, &child_st) != 0)) {
        LOGD("ERROR stat(%s): %s", child_ns, strerror(errno));
        return NsState::Error;
    }
    if (unlikely(stat(parent_ns, &parent_st) != 0)) {
        LOGD("ERROR stat(%s): %s", parent_ns, strerror(errno));
        return NsState::Error;
    }

    if (child_st.st_dev == parent_st.st_dev && child_st.st_ino == parent_st.st_ino) {
        return NsState::SharedWithParent;
    }
    return NsState::Isolated;
}

static bool injectMount(const char* src, const char* dst, pid_t pid) {
    char ns_path[64];
    snprintf(ns_path, ARR_LEN(ns_path), "/proc/%d/ns/mnt", pid);

    int ns_fd = open(ns_path, O_RDONLY);
    if (unlikely(ns_fd == -1)) {
        LOGD("ERROR open (%s): %s", ns_path, strerror(errno));
        return false;
    }

    int ns = setns(ns_fd, CLONE_NEWNS);
    close(ns_fd);
    if (unlikely(ns == -1)) {
        LOGD("ERROR setns: %s", strerror(errno));
        return false;
    }

    if (unlikely(mount(src, dst, NULL, MS_BIND, NULL) != 0)) {
        LOGD("ERROR mount: %s", strerror(errno));
        return false;
    }

    return true;
}

static bool receiveProcInfo(int fd, const char** src, const char** dst, pid_t* pid, char* procs_map, bool* matched) {
    *matched = false;
    if (unlikely(!readFull(fd, pid, sizeof(*pid)))) {
        LOGD("ERROR read pid: %s", strerror(errno));
        return false;
    }

    uint8_t proc_len = 0;
    if (unlikely(!readFull(fd, &proc_len, sizeof(proc_len)))) {
        LOGD("ERROR read proc_len: %s", strerror(errno));
        return false;
    }
    if (unlikely(proc_len == 0 || proc_len >= UINT8_MAX)) {
        LOGD("ERROR invalid proc_len=%u", proc_len);
        return false;
    }

    char proc[UINT8_MAX];
    if (unlikely(!readFull(fd, proc, proc_len))) {
        LOGD("ERROR read proc: %s", strerror(errno));
        return false;
    }
    proc[proc_len] = '\0';

    if (!getMountSrcDst(procs_map, proc, proc_len, src, dst)) return true;
    *matched = true;
    LOGD("%s: %s -> %s", proc, *src, *dst);
    return true;
}

static void companionHandler(int fd) {
    uint8_t done = CMD_DONE;
    char* procs_map = readFileToNullStr("/data/adb/modules/rvmm-zygisk-mount/procs_map");
    if (procs_map == nullptr) {
        (void)writeFull(fd, &done, sizeof(done));
        return;
    }

    const char *src, *dst;
    pid_t pid;
    bool matched = false;
    bool ok = receiveProcInfo(fd, &src, &dst, &pid, procs_map, &matched);
    if (!ok || !matched) {
        if (ok) (void)writeFull(fd, &done, sizeof(done));
        free(procs_map);
        return;
    }

    NsState state = checkMountNsIsolation(pid);
    if (state == NsState::SharedWithParent) {
        uint8_t cmd = CMD_UNSHARE;
        uint8_t ack = 0;
        if (!writeFull(fd, &cmd, sizeof(cmd)) || !readFull(fd, &ack, sizeof(ack)) || ack != 1) {
            LOGW("WARNING pid=%d failed to isolate mount ns; falling back to mounting anyway (may leak to parent ns)", pid);
            goto do_mount;
        }
        state = checkMountNsIsolation(pid);
    }
    if (state != NsState::Isolated) {
        LOGW("WARNING mount ns isolation not verified for pid=%d (state=%d); falling back to mounting anyway (may leak to parent ns)",
             pid, static_cast<int>(state));
    }

do_mount:
    {
        pid_t child = fork();
        if (child == 0) {
            injectMount(src, dst, pid);
            exit(0);
        } else if (child == -1) {
            LOGD("ERROR fork: %s", strerror(errno));
        } else {
            int s;
            waitpid(child, &s, 0);
        }
    }

    (void)writeFull(fd, &done, sizeof(done));
    free(procs_map);
}

REGISTER_ZYGISK_MODULE(RVMMZygiskMount)
REGISTER_ZYGISK_COMPANION(companionHandler)
