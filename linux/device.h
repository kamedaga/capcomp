#pragma once
#include "file_ops.h"

namespace Capcomp {
// 各モジュールのコンストラクタから登録し、Taskの終了まで保持する。
struct Device_driver {
    bool (*matches)(std::string const &);
    bool (*available)();
    long (*open)(Thread_state &, std::string const &, unsigned, std::shared_ptr<File_ops> &);
    void (*thread_exit)(uint32_t);
    void (*finish)();
    Device_driver *next = nullptr;
};
long open_device(Device_driver &driver, Thread_state &thread, std::string const &name, unsigned flags);
void register_driver(Device_driver &driver);
Device_driver *device_driver(std::string const &path);
void device_thread_exit(uint32_t tid);
void finish_devices();
}
