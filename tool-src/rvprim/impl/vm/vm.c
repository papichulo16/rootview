#include "vm/vm.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "vm/vm_config.h"
#include "vm/vm_qemu.h"
#include "vm/vm_state.h"
#include "vm/vm_store.h"

int vm_create(const vm_config_t *cfg, char *err, size_t err_len) {
    if (cfg->name[0] == '\0') {
        if (err) snprintf(err, err_len, "vm name must not be empty");
        return -1;
    }
    if (vm_store_exists(cfg->name)) {
        if (err) snprintf(err, err_len, "vm '%s' already exists", cfg->name);
        return -1;
    }
    if (vm_store_make_dir(cfg->name) != 0) {
        if (err) snprintf(err, err_len, "failed to create store directory for '%s'", cfg->name);
        return -1;
    }
    if (vm_config_save(cfg) != 0) {
        if (err) snprintf(err, err_len, "failed to write config for '%s'", cfg->name);
        return -1;
    }

    vm_runtime_state_t st = {0};
    st.status = VM_STATUS_STOPPED;
    vm_state_save(cfg->name, &st);
    return 0;
}

int vm_start(const char *name, char *err, size_t err_len) {
    if (!vm_store_exists(name)) {
        if (err) snprintf(err, err_len, "vm '%s' does not exist", name);
        return -1;
    }

    vm_config_t cfg;
    vm_config_load(name, &cfg);

    vm_runtime_state_t st;
    vm_state_load(name, &st);
    if (vm_state_is_alive(&st)) {
        if (err) snprintf(err, err_len, "vm '%s' is already running (pid %d)", name, st.pid);
        return -1;
    }

    char dir[PATH_MAX], qmp[PATH_MAX], mon[PATH_MAX], kvmi[PATH_MAX] = "", log[PATH_MAX];
    vm_store_dir(name, dir);
    snprintf(qmp, sizeof(qmp), "%s/qmp.sock", dir);
    snprintf(mon, sizeof(mon), "%s/monitor.sock", dir);
    if (cfg.kvmi_enabled) snprintf(kvmi, sizeof(kvmi), "%s/kvmi.sock", dir);
    vm_store_log_path(name, log);

    pid_t pid;
    if (qemu_spawn(&cfg, qmp, mon, kvmi, log, &pid) != 0) {
        if (err) snprintf(err, err_len, "qemu failed to start, see %s", log);
        return -1;
    }

    memset(&st, 0, sizeof(st));
    st.status = VM_STATUS_RUNNING;
    st.pid = pid;
    st.started_at = time(NULL);
    snprintf(st.qmp_socket, sizeof(st.qmp_socket), "%s", qmp);
    snprintf(st.monitor_socket, sizeof(st.monitor_socket), "%s", mon);
    snprintf(st.kvmi_socket, sizeof(st.kvmi_socket), "%s", kvmi);
    vm_state_save(name, &st);
    return 0;
}

int vm_stop(const char *name, char *err, size_t err_len) {
    if (!vm_store_exists(name)) {
        if (err) snprintf(err, err_len, "vm '%s' does not exist", name);
        return -1;
    }

    vm_runtime_state_t st;
    vm_state_load(name, &st);
    if (!vm_state_is_alive(&st)) {
        if (err) snprintf(err, err_len, "vm '%s' is not running", name);
        return -1;
    }

    qemu_stop(st.pid);

    memset(&st, 0, sizeof(st));
    st.status = VM_STATUS_STOPPED;
    vm_state_save(name, &st);
    return 0;
}

int vm_restart(const char *name, char *err, size_t err_len) {
    vm_stop(name, NULL, 0); /* best effort, ok if it wasn't running */
    return vm_start(name, err, err_len);
}

int vm_destroy(const char *name, bool force, char *err, size_t err_len) {
    if (!vm_store_exists(name)) {
        if (err) snprintf(err, err_len, "vm '%s' does not exist", name);
        return -1;
    }

    vm_runtime_state_t st;
    vm_state_load(name, &st);
    if (vm_state_is_alive(&st)) {
        if (!force) {
            if (err) snprintf(err, err_len, "vm '%s' is running, stop it first or pass --force", name);
            return -1;
        }
        qemu_stop(st.pid);
    }

    if (vm_store_remove_dir(name) != 0) {
        if (err) snprintf(err, err_len, "failed to remove store directory for '%s'", name);
        return -1;
    }
    return 0;
}
