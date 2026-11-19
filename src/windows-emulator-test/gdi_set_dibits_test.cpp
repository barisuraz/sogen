#include "emulation_test_utils.hpp"
#include <syscall_utils.hpp>

namespace sogen::syscalls
{
    uint64_t handle_NtGdiCreateCompatibleDC(const syscall_context& c, hdc dc);
    uint64_t handle_NtGdiCreateBitmap(const syscall_context& c, uint32_t width, uint32_t height, uint32_t planes, uint32_t bits_pixel,
                                      emulator_pointer bits);
    uint64_t handle_NtGdiSelectBitmap(const syscall_context& c, hdc dc, handle bitmap);
    int handle_NtGdiSetDIBitsToDeviceInternal(const syscall_context& c, hdc dc, int x_dest, int y_dest, uint32_t width, uint32_t height,
                                              int x_src, int y_src, uint32_t start_scan, uint32_t scan_lines, emulator_pointer bits,
                                              emulator_pointer info, uint32_t color_use, uint32_t max_bits, uint32_t max_info,
                                              uint32_t transform_coordinates, uint64_t color_transform);
    COLORREF handle_NtGdiSetPixel(const syscall_context& c, hdc dc, int x, int y, COLORREF color);
    COLORREF handle_NtGdiGetPixel(const syscall_context& c, hdc dc, int x, int y);
    uint64_t handle_NtGdiCreateDIBitmapInternal(const syscall_context& c, hdc dc, int32_t width, int32_t height, uint32_t init,
                                                emulator_pointer bits, emulator_pointer info, uint32_t usage, uint32_t max_info,
                                                uint32_t max_bits, uint32_t flags, uint64_t color_transform);
    int handle_NtGdiGetDIBitsInternal(const syscall_context& c, hdc dc, handle bitmap, uint32_t start_scan, uint32_t scan_lines,
                                      emulator_pointer bits, emulator_pointer info, uint32_t usage, uint32_t max_bits,
                                      uint32_t max_info);
}

namespace sogen::test
{
    namespace
    {
        constexpr int k_canvas_width = 8;
        constexpr COLORREF k_background = 0x777777;
        constexpr std::array<uint32_t, 4> k_dib_row = {0x00112233, 0x00445566, 0x00778899, 0x00AABBCC};

        COLORREF dib_pixel_as_colorref(const uint32_t pixel)
        {
            return ((pixel & 0xFF) << 16) | (pixel & 0xFF00) | ((pixel >> 16) & 0xFF);
        }

        class GdiSetDIBitsTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                this->emu.setup_process_if_necessary();

                this->dc = static_cast<hdc>(syscalls::handle_NtGdiCreateCompatibleDC(this->context(), 0));
                ASSERT_NE(0u, this->dc);
                const auto bitmap = syscalls::handle_NtGdiCreateBitmap(this->context(), k_canvas_width, 1, 1, 32, 0);
                ASSERT_NE(0u, bitmap);
                syscalls::handle_NtGdiSelectBitmap(this->context(), this->dc, make_handle(bitmap));
                for (int x = 0; x < k_canvas_width; ++x)
                {
                    syscalls::handle_NtGdiSetPixel(this->context(), this->dc, x, 0, k_background);
                }

                this->info = this->emu.memory.allocate_memory(0x1000, memory_permission::read_write);
                this->bits = this->info + 0x100;
                const EMU_BITMAPINFOHEADER header{
                    .biSize = sizeof(EMU_BITMAPINFOHEADER),
                    .biWidth = static_cast<LONG>(k_dib_row.size()),
                    .biHeight = 1,
                    .biPlanes = 1,
                    .biBitCount = 32,
                    .biCompression = 0,
                    .biSizeImage = 0,
                    .biXPelsPerMeter = 0,
                    .biYPelsPerMeter = 0,
                    .biClrUsed = 0,
                    .biClrImportant = 0,
                };
                this->emu.memory.write_memory(this->info, &header, sizeof(header));
                this->emu.memory.write_memory(this->bits, k_dib_row.data(), sizeof(k_dib_row));
            }

            syscall_context context()
            {
                return {.win_emu = this->emu, .emu = this->emu.vcpu(0).cpu, .vcpu = this->emu.vcpu(0), .proc = this->emu.process};
            }

            int set_dibits(const int x_dest, const uint32_t width, const int x_src)
            {
                return syscalls::handle_NtGdiSetDIBitsToDeviceInternal(this->context(), this->dc, x_dest, 0, width, 1, x_src, 0, 0, 1,
                                                                       this->bits, this->info, 0, sizeof(k_dib_row), 0, 0, 0);
            }

            COLORREF pixel(const int x)
            {
                return syscalls::handle_NtGdiGetPixel(this->context(), this->dc, x, 0);
            }

            windows_emulator emu = create_sample_emulator();
            hdc dc{};
            emulator_pointer info{};
            emulator_pointer bits{};
        };
    }

    TEST_F(GdiSetDIBitsTest, SourceColumnsLeftOfTheDibAreNotDrawn)
    {
        EXPECT_EQ(1, this->set_dibits(0, 6, -2));

        EXPECT_EQ(k_background, this->pixel(0));
        EXPECT_EQ(k_background, this->pixel(1));
        for (int x = 2; x < 6; ++x)
        {
            EXPECT_EQ(dib_pixel_as_colorref(k_dib_row[static_cast<size_t>(x - 2)]), this->pixel(x)) << "column " << x;
        }
        EXPECT_EQ(k_background, this->pixel(6));
        EXPECT_EQ(k_background, this->pixel(7));
    }

    TEST_F(GdiSetDIBitsTest, SourceColumnsRightOfTheDibAreNotDrawn)
    {
        EXPECT_EQ(1, this->set_dibits(0, 6, 2));

        EXPECT_EQ(dib_pixel_as_colorref(k_dib_row[2]), this->pixel(0));
        EXPECT_EQ(dib_pixel_as_colorref(k_dib_row[3]), this->pixel(1));
        for (int x = 2; x < k_canvas_width; ++x)
        {
            EXPECT_EQ(k_background, this->pixel(x)) << "column " << x;
        }
    }

    TEST_F(GdiSetDIBitsTest, GetDiBitsPreserves24BppStridePixelsAndSupportsTopDownAnd32Bpp)
    {
        constexpr int w = 5;
        constexpr int h = 3;
        constexpr size_t stride24 = 16;
        constexpr size_t sz24 = stride24 * h;
        constexpr size_t sz32 = static_cast<size_t>(w) * 4 * h;

        std::array<uint8_t, sz24> src24{};
        src24.fill(0x5A);
        for (int y = 0; y < h; ++y)
        {
            for (int x = 0; x < w; ++x)
            {
                const size_t off = static_cast<size_t>(y) * stride24 + static_cast<size_t>(x) * 3;
                src24[off + 0] = static_cast<uint8_t>(0x10 + y * 20 + x * 3);
                src24[off + 1] = static_cast<uint8_t>(0x40 + y * 15 + x * 5);
                src24[off + 2] = static_cast<uint8_t>(0x80 + y * 10 + x * 7);
            }
        }

        const auto src_info = this->emu.memory.allocate_memory(0x1000, memory_permission::read_write);
        const auto src_bits = src_info + 0x100;
        EMU_BITMAPINFOHEADER in_hdr{};
        in_hdr.biSize = sizeof(EMU_BITMAPINFOHEADER);
        in_hdr.biWidth = w;
        in_hdr.biHeight = h;
        in_hdr.biPlanes = 1;
        in_hdr.biBitCount = 24;
        in_hdr.biSizeImage = static_cast<DWORD>(sz24);
        this->emu.memory.write_memory(src_info, &in_hdr, sizeof(in_hdr));
        this->emu.memory.write_memory(src_bits, src24.data(), src24.size());

        const auto dib = syscalls::handle_NtGdiCreateDIBitmapInternal(this->context(), this->dc, w, h, CBM_INIT, src_bits, src_info, 0,
                                                                      sizeof(in_hdr), static_cast<uint32_t>(sz24), 0, 0);
        ASSERT_NE(0u, dib);

        const auto out_info = src_info + 0x300;
        const auto out_bits = src_info + 0x400;

        EMU_BITMAPINFOHEADER q_hdr{};
        q_hdr.biSize = sizeof(EMU_BITMAPINFOHEADER);
        q_hdr.biBitCount = 24;
        this->emu.memory.write_memory(out_info, &q_hdr, sizeof(q_hdr));
        EXPECT_EQ(h, syscalls::handle_NtGdiGetDIBitsInternal(this->context(), this->dc, make_handle(dib), 0, h, 0, out_info, 0, 0,
                                                             sizeof(q_hdr)));
        const auto q_out = this->emu.memory.read_memory<EMU_BITMAPINFOHEADER>(out_info);
        EXPECT_EQ(w, q_out.biWidth);
        EXPECT_EQ(h, q_out.biHeight);
        EXPECT_EQ(24u, q_out.biBitCount);
        EXPECT_EQ(sz24, q_out.biSizeImage);

        std::array<uint8_t, sz24 + 32> out24{};
        out24.fill(0xAA);
        this->emu.memory.write_memory(out_bits, out24.data(), out24.size());
        this->emu.memory.write_memory(out_info, &in_hdr, sizeof(in_hdr));
        EXPECT_EQ(h, syscalls::handle_NtGdiGetDIBitsInternal(this->context(), this->dc, make_handle(dib), 0, h, out_bits, out_info, 0,
                                                             static_cast<uint32_t>(sz24), sizeof(in_hdr)));
        const auto b24_hdr = this->emu.memory.read_memory<EMU_BITMAPINFOHEADER>(out_info);
        EXPECT_EQ(24u, b24_hdr.biBitCount);
        EXPECT_EQ(sz24, b24_hdr.biSizeImage);
        this->emu.memory.read_memory(out_bits, out24.data(), out24.size());
        for (int y = 0; y < h; ++y)
        {
            for (int x = 0; x < w; ++x)
            {
                const size_t off = static_cast<size_t>(y) * stride24 + static_cast<size_t>(x) * 3;
                EXPECT_EQ(src24[off + 0], out24[off + 0]);
                EXPECT_EQ(src24[off + 1], out24[off + 1]);
                EXPECT_EQ(src24[off + 2], out24[off + 2]);
            }
        }
        for (size_t i = sz24; i < out24.size(); ++i)
        {
            EXPECT_EQ(0xAAu, out24[i]);
        }

        EMU_BITMAPINFOHEADER top_hdr = in_hdr;
        top_hdr.biHeight = -h;
        std::array<uint8_t, sz24> top24{};
        this->emu.memory.write_memory(out_info, &top_hdr, sizeof(top_hdr));
        EXPECT_EQ(h, syscalls::handle_NtGdiGetDIBitsInternal(this->context(), this->dc, make_handle(dib), 0, h, out_bits, out_info, 0,
                                                             static_cast<uint32_t>(sz24), sizeof(top_hdr)));
        const auto top_out_hdr = this->emu.memory.read_memory<EMU_BITMAPINFOHEADER>(out_info);
        EXPECT_EQ(-h, top_out_hdr.biHeight);
        EXPECT_EQ(24u, top_out_hdr.biBitCount);
        this->emu.memory.read_memory(out_bits, top24.data(), top24.size());
        for (int y = 0; y < h; ++y)
        {
            const int src_y = h - 1 - y;
            for (int x = 0; x < w; ++x)
            {
                const size_t goff = static_cast<size_t>(y) * stride24 + static_cast<size_t>(x) * 3;
                const size_t eoff = static_cast<size_t>(src_y) * stride24 + static_cast<size_t>(x) * 3;
                EXPECT_EQ(src24[eoff + 0], top24[goff + 0]);
                EXPECT_EQ(src24[eoff + 1], top24[goff + 1]);
                EXPECT_EQ(src24[eoff + 2], top24[goff + 2]);
            }
        }

        EMU_BITMAPINFOHEADER hdr32 = in_hdr;
        hdr32.biBitCount = 32;
        hdr32.biSizeImage = static_cast<DWORD>(sz32);
        std::array<uint8_t, sz32> out32{};
        this->emu.memory.write_memory(out_info, &hdr32, sizeof(hdr32));
        EXPECT_EQ(h, syscalls::handle_NtGdiGetDIBitsInternal(this->context(), this->dc, make_handle(dib), 0, h, out_bits, out_info, 0,
                                                             static_cast<uint32_t>(sz32), sizeof(hdr32)));
        const auto hdr32_out = this->emu.memory.read_memory<EMU_BITMAPINFOHEADER>(out_info);
        EXPECT_EQ(32u, hdr32_out.biBitCount);
        EXPECT_EQ(sz32, hdr32_out.biSizeImage);
        this->emu.memory.read_memory(out_bits, out32.data(), out32.size());
        for (int y = 0; y < h; ++y)
        {
            for (int x = 0; x < w; ++x)
            {
                const size_t eoff = static_cast<size_t>(y) * stride24 + static_cast<size_t>(x) * 3;
                const size_t goff = static_cast<size_t>(y) * w * 4 + static_cast<size_t>(x) * 4;
                EXPECT_EQ(src24[eoff + 0], out32[goff + 0]);
                EXPECT_EQ(src24[eoff + 1], out32[goff + 1]);
                EXPECT_EQ(src24[eoff + 2], out32[goff + 2]);
            }
        }
    }
}
