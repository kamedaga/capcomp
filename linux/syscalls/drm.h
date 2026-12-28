#pragma once
#include "../task.h"

namespace Capcomp {
bool drm_available();
L4::Cap<void> dma_buf_token(File_object const &file);
bool receive_dma_buf(File_object &file, L4Re::Util::Unique_cap<void> token);
long open_drm(Thread_state &thread, std::string const &name, unsigned flags);
long drm_ioctl(Thread_state &thread, Registers const &r);
std::shared_ptr<Memory_backing> drm_mapping(File_object &file, uint64_t offset, size_t size);
}
