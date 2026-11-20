#include "emulation_test_utils.hpp"

#include <array>
#include <cstring>
#include <vector>

namespace sogen::test
{
    namespace
    {
        constexpr ULONG ioctl_afd_bind = 0x12003;
        constexpr ULONG ioctl_afd_start_listen = 0x1200B;
        constexpr ULONG ioctl_afd_wait_for_listen = 0x1200C;
        constexpr ULONG ioctl_afd_accept = 0x12010;
        constexpr ULONG ioctl_afd_receive = 0x12017;
        constexpr ULONG ioctl_afd_send = 0x1201F;
        constexpr ULONG ioctl_afd_get_address = 0x1202F;
        constexpr ULONG ioctl_afd_query_receive_info = 0x12033;
        constexpr ULONG ioctl_afd_super_connect = 0x120C7;

        constexpr uint8_t untouched = 0xCC;

        struct endpoint_creation_data
        {
            uint64_t flags{};
            std::array<char, 16> packet{};
            uint64_t group{};
            int32_t address_family{2};
            int32_t type{1};
            int32_t protocol{6};
        };

        struct guest_sockaddr_in
        {
            int16_t family{};
            uint16_t port{};
            std::array<uint8_t, 4> address{};
            std::array<uint8_t, 8> zero{};
        };

        struct afd_receive_information
        {
            ULONG bytes_available{};
            ULONG expedited_bytes_available{};
        };

        static_assert(sizeof(afd_receive_information) == 8);

        guest_sockaddr_in loopback(const uint16_t port)
        {
            return {.family = 2, .port = htons(port), .address = {127, 0, 0, 1}};
        }

        template <typename T>
        void put(std::vector<std::byte>& bytes, const size_t offset, const T& value)
        {
            bytes.resize(std::max(bytes.size(), offset + sizeof(T)));
            memcpy(bytes.data() + offset, &value, sizeof(T));
        }

        struct stub_available_socket final : network::i_socket
        {
            explicit stub_available_socket(std::shared_ptr<uint32_t> available_bytes)
                : available(std::move(available_bytes))
            {
            }

            void set_blocking(bool) override
            {
            }

            int get_last_error() override
            {
                return 0;
            }

            std::optional<int> get_socket_error() override
            {
                return 0;
            }

            bool is_ready(bool) override
            {
                return true;
            }

            bool is_listening() override
            {
                return false;
            }

            std::optional<network::address> get_local_address() override
            {
                return std::nullopt;
            }

            std::optional<network::address> get_remote_address() override
            {
                return std::nullopt;
            }

            bool bind(const network::address&) override
            {
                return true;
            }

            bool connect(const network::address&) override
            {
                return true;
            }

            bool listen(int) override
            {
                return true;
            }

            std::unique_ptr<network::i_socket> accept(network::address&) override
            {
                return nullptr;
            }

            sent_size send(std::span<const std::byte>) override
            {
                return -1;
            }

            sent_size sendto(const network::address&, std::span<const std::byte>) override
            {
                return -1;
            }

            sent_size recv(std::span<std::byte>) override
            {
                return -1;
            }

            sent_size recvfrom(network::address&, std::span<std::byte>) override
            {
                return -1;
            }

            uint32_t bytes_available() override
            {
                return *this->available;
            }

            std::shared_ptr<uint32_t> available{};
        };

        struct stub_available_socket_factory final : network::socket_factory
        {
            std::shared_ptr<uint32_t> available = std::make_shared<uint32_t>(0);

            std::unique_ptr<network::i_socket> create_socket(int, int, int) override
            {
                return std::make_unique<stub_available_socket>(this->available);
            }

            int poll_sockets(std::span<network::poll_entry>) override
            {
                return 0;
            }

            std::vector<network::address> get_local_addresses(int) override
            {
                return {};
            }
        };

        class AfdReceiveInfoTest : public testing::Test
        {
          protected:
            void init_emulator(std::unique_ptr<network::socket_factory> factory)
            {
                emulator_interfaces interfaces{};
                interfaces.ui = std::make_unique<null_ui_backend>();
                interfaces.audio = std::make_unique<null_audio_backend>();
                interfaces.console = std::make_unique<null_console_backend>();
                interfaces.socket_factory = std::move(factory);
                this->emu = std::make_unique<windows_emulator>(
                    create_x86_64_emulator_from_environment(),
                    emulator_settings{.disable_logging = true, .emulation_root = get_emulator_root(), .load_registry = false},
                    emulator_callbacks{}, std::move(interfaces));
                this->storage = this->emu->memory.allocate_memory(0x2000, memory_permission::read_write);
            }

            handle open_endpoint()
            {
                const endpoint_creation_data creation{};
                this->emu->memory.write_memory(this->storage + creation_offset, &creation, sizeof(creation));
                return this->emu->process.devices.store(io_device_container{
                    u"Afd\\Endpoint", *this->emu, {.buffer = this->storage + creation_offset, .length = sizeof(creation)}});
            }

            NTSTATUS request(const handle endpoint, const ULONG code, const std::span<const std::byte> input,
                             const ULONG output_length = 0)
            {
                this->emu->memory.write_memory(this->storage + input_offset, input.data(), input.size());
                this->emu->memory.set_memory(this->storage + output_offset, untouched, output_capacity);
                const emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>> iosb{this->emu->memory, this->storage + status_offset};

                io_device_context c{this->emu->memory};
                c.source_handle = endpoint;
                c.io_control_code = code;
                c.io_status_block = iosb;
                c.input_buffer = this->storage + input_offset;
                c.input_buffer_length = static_cast<ULONG>(input.size());
                c.output_buffer = output_length ? this->storage + output_offset : 0;
                c.output_buffer_length = output_length;

                const auto status = this->emu->process.devices.get(endpoint)->execute_ioctl(*this->emu, c);
                this->information = iosb.read().Information;
                return status;
            }

            NTSTATUS query_receive_info(const handle endpoint, const ULONG output_length = sizeof(afd_receive_information))
            {
                return this->request(endpoint, ioctl_afd_query_receive_info, {}, output_length);
            }

            afd_receive_information read_receive_info() const
            {
                return this->emu->memory.read_memory<afd_receive_information>(this->storage + output_offset);
            }

            std::vector<std::byte> one_buffer(const ULONG length)
            {
                std::vector<std::byte> wsabuf{};
                put(wsabuf, 0, length);
                put(wsabuf, 8, this->storage + data_offset);
                this->emu->memory.write_memory(this->storage + wsabuf_offset, wsabuf.data(), wsabuf.size());

                std::vector<std::byte> info{};
                put(info, 0, this->storage + wsabuf_offset);
                put(info, 8, ULONG{1});
                put(info, 16, ULONG{0});
                info.resize(24);
                return info;
            }

            static constexpr uint64_t creation_offset = 0x000;
            static constexpr uint64_t status_offset = 0x100;
            static constexpr uint64_t input_offset = 0x200;
            static constexpr uint64_t wsabuf_offset = 0x300;
            static constexpr uint64_t output_offset = 0x400;
            static constexpr size_t output_capacity = 0x200;
            static constexpr uint64_t data_offset = 0x800;

            std::unique_ptr<windows_emulator> emu{};
            uint64_t storage{};
            uint64_t information{};
        };
    }

    TEST_F(AfdReceiveInfoTest, QueriesBytesAvailableAndChecksOutputBufferSize)
    {
        auto factory = std::make_unique<stub_available_socket_factory>();
        auto* raw_factory = factory.get();
        this->init_emulator(std::move(factory));

        const auto endpoint = this->open_endpoint();

        *raw_factory->available = 0;
        ASSERT_EQ(STATUS_SUCCESS, this->query_receive_info(endpoint));
        EXPECT_EQ(sizeof(afd_receive_information), this->information);
        auto info = this->read_receive_info();
        EXPECT_EQ(0u, info.bytes_available);
        EXPECT_EQ(0u, info.expedited_bytes_available);

        *raw_factory->available = 17;
        ASSERT_EQ(STATUS_SUCCESS, this->query_receive_info(endpoint));
        EXPECT_EQ(sizeof(afd_receive_information), this->information);
        info = this->read_receive_info();
        EXPECT_EQ(17u, info.bytes_available);
        EXPECT_EQ(0u, info.expedited_bytes_available);

        EXPECT_EQ(STATUS_BUFFER_TOO_SMALL, this->query_receive_info(endpoint, sizeof(afd_receive_information) - 1));
    }

    TEST_F(AfdReceiveInfoTest, ReportsQueuedStaticTcpBytesBeforeAndAfterReceive)
    {
        this->init_emulator(network::create_static_socket_factory());

        const auto listener = this->open_endpoint();
        std::vector<std::byte> bind_info{};
        put(bind_info, 4, loopback(0));
        ASSERT_EQ(STATUS_SUCCESS, this->request(listener, ioctl_afd_bind, bind_info));

        std::vector<std::byte> listen_info{};
        put(listen_info, 4, ULONG{4});
        put(listen_info, 8, ULONG{0});
        ASSERT_EQ(STATUS_SUCCESS, this->request(listener, ioctl_afd_start_listen, listen_info));

        ASSERT_EQ(STATUS_SUCCESS, this->request(listener, ioctl_afd_get_address, {}, sizeof(guest_sockaddr_in)));
        const auto port = ntohs(this->emu->memory.read_memory<guest_sockaddr_in>(this->storage + output_offset).port);
        ASSERT_NE(0, port);

        const auto client = this->open_endpoint();
        std::vector<std::byte> client_bind{};
        put(client_bind, 4, guest_sockaddr_in{.family = 2});
        ASSERT_EQ(STATUS_SUCCESS, this->request(client, ioctl_afd_bind, client_bind));

        std::vector<std::byte> connect_info{};
        put(connect_info, 4, LONG{1});
        put(connect_info, 8, USHORT{14});
        put(connect_info, 10, loopback(port));
        connect_info.resize(26);
        ASSERT_EQ(STATUS_SUCCESS, this->request(client, ioctl_afd_super_connect, connect_info));

        ASSERT_EQ(STATUS_SUCCESS, this->request(listener, ioctl_afd_wait_for_listen, {}, 20));
        const auto sequence = this->emu->memory.read_memory<LONG>(this->storage + output_offset);

        const auto server = this->open_endpoint();
        std::vector<std::byte> accept_info{};
        put(accept_info, 4, sequence);
        put(accept_info, 8, server.bits);
        ASSERT_EQ(STATUS_SUCCESS, this->request(listener, ioctl_afd_accept, accept_info));

        ASSERT_EQ(STATUS_SUCCESS, this->query_receive_info(server));
        EXPECT_EQ(0u, this->read_receive_info().bytes_available);

        constexpr std::string_view payload = "HELLO_FIONREAD";
        this->emu->memory.write_memory(this->storage + data_offset, payload.data(), payload.size());
        ASSERT_EQ(STATUS_SUCCESS, this->request(client, ioctl_afd_send, this->one_buffer(static_cast<ULONG>(payload.size()))));

        ASSERT_EQ(STATUS_SUCCESS, this->query_receive_info(server));
        EXPECT_EQ(payload.size(), this->read_receive_info().bytes_available);
        EXPECT_EQ(0u, this->read_receive_info().expedited_bytes_available);

        ASSERT_EQ(STATUS_SUCCESS, this->request(server, ioctl_afd_receive, this->one_buffer(64)));
        EXPECT_EQ(payload.size(), this->information);

        ASSERT_EQ(STATUS_SUCCESS, this->query_receive_info(server));
        EXPECT_EQ(0u, this->read_receive_info().bytes_available);
    }
}
