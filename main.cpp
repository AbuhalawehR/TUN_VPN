//C++ TUN Daemon Program

#include <iostream>
#include <cstdlib>  //atoi
#include <cstring>
#include <linux/if.h>   //Linux NI defs: struct ifreq & IFNAMSIZ constant (16 bytes)
#include <linux/if_tun.h>   //TUN/TAP driver defs: ioctl flags (IFF_TUN, IFF_NO_PI, TUNSETIFF)
#include <fcntl.h>  //(File control) open(), O_RDWR
#include <unistd.h> //POSIX API, read(), write(), open() calls
#include <sys/ioctl.h>  //ioctl() (I/O control)
#include <cstdint>
#include <sys/socket.h> //socket(), bind(), sendto(), AF_INET, SOCK_DGRAM
#include <netinet/in.h> //struct sockaddr_in, htons()
#include <arpa/inet.h>  //inet_pton() (converts ip to binary ip)
#include <sys/epoll.h>  //epoll (epoll_create1(), epoll_ctl(), epoll_wait(), epoll_event struct, etc)
#include <sodium.h> //libsodium AEAD encryption

//Allocates or binds to TUN VN device
int tun_alloc(char *dev){    //*dev = interface name (e.g. tun0)
    struct ifreq ifr;   //(interface-request) configures network device params (name, IP, MTU, flags) via ioctl
    int fd; //(File descriptor) returned from /dev/net/tu
    int err;    //Return status of ioctl() system call

    //Open TUN character device
    //Creates new userspace handle to VN when opened
    //O_RDWR means it needs both read (packets from OS) and write (inject into OS)
    //nonblock means to kernel if read or write on this fd have no data rdy or its buffer is currnetly full, 
    // do NOT put this thread to sleep immediately, return -1 instead
    //Try to open device
    if ( (fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK)) < 0){
        //If failed to open
        perror("Failed to open /dev/net/tun");
        return fd;  //Returns -1 to caller
    }
    
    //(By default OS doesnt clean RAM it gives and may leave leftover junk bits from previous running)
    //Takes starting addr in memory, sets every byte to 0, and covers entire size of struct
    std::memset(&ifr, 0, sizeof(ifr));

    /*
    Configures flags for this VI
    IFF_TUN - configures interface as TUN device
    IFF_NO_PI - (No packet info) by default, TUN adds 4-byte metadata header to every packet read
    */
    //Set interface to TUN and does not attach 4-byte header to each packet
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;

    //If specific interface name is provided (like tun0)
    if (*dev)
        //Copy requested name into ifr.ifr_name, capped at IFNAMSIZ (16) bytes
        std::strncpy(ifr.ifr_name, dev, IFNAMSIZ);  //IFNAMSIZ = kernel constant usually 16 bytes
    
    //Issue I/O control command to kernel
    //TUNSETIFF tells driver to register NI within ifr and bind it to fd
    //Kernel inspects ifr_name and makes a new dynamic name (tun0, tun1, etc)
    //Reqs CAP_NET_ADMIN (root) privileges
    //&ifr assigns ifr_name with new name that was generated
    if ( (err = ioctl(fd, TUNSETIFF, (void *) &ifr)) < 0){
        //If unprivileged user runs program or if interface with that name is already used
        perror("ioctl(TUNSETIFF) failed");
        close(fd);  //Close fd to prevent leak if registration fails
        return err; //Returns -1
    }

    //Copies interface name into dev buffer so they know what it was named
    strcpy(dev, ifr.ifr_name);

    //Return open file descriptor which keeps tun0 alive while open
    //Returns -1 if any system call fails
    return fd;
}

//Standard MTU size + 64B (16B AEAD auth tag, 16B VPN header w/ IV)
static constexpr size_t buff_max = 1600;
//AEAD constants
static constexpr size_t NONCE_LEN = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;   //24B nonce
static constexpr size_t TAG_LEN = crypto_aead_xchacha20poly1305_ietf_ABYTES;    //16B auth tag

int main(int argc, char* argv[]){
    if (sodium_init() < 0){
        std::cerr << "Failed to initialize libsodium" << std::endl;
        return 1;
    }

    //Temp 32B pre-shared key (both peers use same).
    //(In future, will be loaded from chmod 600 keyfile instead of hardcoding)
    const unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10, 
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x20};
    
    std::string tun_arg = "tun%d";
    std::string remote_ip = "127.0.0.1";    //Default ip
    int local_port = 5000, remote_port = 5001;  //Default ports if no flags

    for (int i = 1; i < argc; i++){
        std::string arg = argv[i];
        if (arg == "--tun" && i + 1 < argc)
            tun_arg = argv[++i];
        else if (arg == "--local-port" && i + 1 < argc)
            local_port = std::atoi(argv[++i]);
        else if (arg == "--remote-port" && i + 1 < argc)
            remote_port = std::atoi(argv[++i]);
        else if (arg == "--remote-ip" && i + 1 < argc)
            remote_ip = argv[++i];
        else{
            std::cerr << "Usage: " << argv[0]
                    << " [--tun <name] [--local-port <port>] [--remote-port <port>] [--remote-ip <ip>]" << std::endl;
            return 1; 
        }
    }

    char dev_name[IFNAMSIZ];
    std::memset(dev_name, 0, sizeof(dev_name));
    std::strncpy(dev_name, tun_arg.c_str(), IFNAMSIZ-1);

    std::cout << "Allocating TUN device..." << std::endl;

    //Call function to create interface and get descriptor
    int tun_fd = tun_alloc(dev_name);

    //Unix file descriptors: 0 = stdin, 1 = stdout, 2 = stderr, 3+ = files/sockets
    if (tun_fd < 0){
        std::cerr << "Failed to allocate device for non-root/non-CAP_NET_ADMIN" << std::endl;
        return 1;   //non-zero indicating error
    }

    std::cout << "Successfully allocated interface: " << dev_name
              << " (fd: " << tun_fd << ")" << std:: endl;

    //Creates IPv4 (AF_INET) UDP datagram socket
    //sock_nonblock does same thing as as O_nonblock, setting non_blocking flag on udp socket at
    // creation time (saving separate fcntl() call)
    int udp_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);    //UDP File Descriptor used to send packets intercepted from kernel
    if (udp_fd < 0){
        perror("Failed to create UDP socket");
        close(tun_fd);
        return 1;
    }

    //Configures local UDP address () 0.0.0.0, inputted port, and binds
    struct sockaddr_in local_addr{};
    //std::memset(&local_addr, 0, sizeof(local_addr)); (took out bc I initialized to 0 using {})
    local_addr.sin_family = AF_INET;    //IPv4
    local_addr.sin_port = htons(static_cast<uint16_t>(local_port));  //host->network short
    // ^ (use htons bc cpu stores in little-endian but I require big-endian so htons flips 16-bit port 
    // #'s bytes so kernel puts port 5000 on wire instead of port 34835)
    local_addr.sin_addr.s_addr = INADDR_ANY;
    //inet_pton(AF_INET, "127.0.0.1", &local_addr.sin_addr);  //Convert ip string to bytes


    if (bind(udp_fd, (struct sockaddr*)&local_addr, sizeof(local_addr)) < 0){
        perror("Failed to bind");
        close(udp_fd);
        close(tun_fd);
        return 1;
    }

    //Configures remote peer's UDP address to inputted flag (default 127.0.0.1), inputted port (default 5001), then binds
    struct sockaddr_in remote_addr{};
    //std::memset(&remote_addr, 0, sizeof(remote_addr)); (Same reasoning as above)
    remote_addr.sin_family = AF_INET;
    remote_addr.sin_port = htons(static_cast<uint16_t>(remote_port));
    if (inet_pton(AF_INET, remote_ip.c_str(), &remote_addr.sin_addr) <= 0){
        std::cerr << "Invalid remote IP address: " << remote_ip << std::endl;
        close(udp_fd);
        close(tun_fd);
        return 1;
    }
  

    //Buffer to hold incoming raw packets
    //uint8_t buffer[buff_max]; useless after implementing encryption

    //Creating epoll instance to register both fd's later
    int epoll_fd = epoll_create1(0);    //0 flags
    if (epoll_fd < 0){
        perror("Failed to create epoll instance");
        close(udp_fd);
        close(tun_fd);
        return 1;
    }

    struct epoll_event ev{};    //zero initialization ensures no unitialized bits leak into flags or data
    ev.events = EPOLLIN;    //EPOLLIN used to notify when fd has incoming data ready to be read
                            //tun_fd - packets routed into tun. udp_fd - datagram received by network

    //Register tun_fd for outbound packets
    ev.data.fd = tun_fd;
    //epoll control ops. add registers tun into epoll list. &ev passes memory addr of epoll_event variable to ctl call
    //           (int epfd, int op, int fd, struct epoll_event *_nullable event)
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, tun_fd, &ev) < 0){
        perror("Failed to register TUN file descriptor in epoll");
        close(epoll_fd);
        close(udp_fd);
        close(tun_fd);
        return 1;
    }

    //Register udp_fd for inbound datagrams from external client
    ev.data.fd = udp_fd;
    //same control ops as tun_fd registration
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, udp_fd, &ev) < 0){
        perror("Failed to register UDP file descriptor in epoll");
        close(epoll_fd);
        close(udp_fd);
        close(tun_fd);
        return 1;
    }

    //Separates plaintext (TUN) & ciphertext (UDP) buffers
    uint8_t tun_buff[buff_max];
    uint8_t udp_buff[NONCE_LEN + TAG_LEN + buff_max];

    constexpr int MAX_EVENTS = 16;  //max ready fd's epoll can report in single call
    struct epoll_event events[MAX_EVENTS];

    std::cout << "Waiting for packets..." << std::endl;


    //Main bidirectional event loop using epoll_wait:
    //polls TUN for packets routed to it by kernel to be encapsulated and sent over UDP
    //polls UDP for incoming packets to be routed and written to TUN
    while (true){

        //Sleep until a registered fd has EPOLLIN event or signal interrupt call
        int nfds = epoll_wait(epoll_fd, events, MAX_EVENTS, -1);
        if (nfds < 0){
            if (errno == EINTR)
                continue;   //Interrupted by a signal. retry epoll_wait
            perror("Failed to create epoll event loop");
            break;
        }

        //Iterate throguh ready fd's from EPOLLIN
        for (int i = 0; i < nfds; i++){
            //ID which of registered fd's triggered this event
            int ready_fd = events[i].data.fd;
            
            if (ready_fd == tun_fd){
                //Outbound (local->TUN->UDP->client)
                //Packet is routed into tun0 and copies packets by raw IP B into buffer
                ssize_t bytes_read = read(tun_fd, tun_buff, sizeof(tun_buff));  //tun_buff[0] starts at 4B ip header

                if (bytes_read < 0){
                    //OS-level read error or interrupt occurred
                    //(skip bc no packet available rn)
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        continue;
                    perror("Failed to read into TUN");
                    continue;
                }

                if (bytes_read == 0)
                    continue;
 
                //Checker for which IP version used and if IFF_NO_PI worked
                //Shifts top 4 bits down to lowest 4 using 0x0F (clears any leftover high bits)
                int ip_version = (tun_buff[0] >> 4) & 0x0F;   //int val 4 for IPv4 or 6 for IPv6
                if (ip_version == 4 && bytes_read >= 20){
                    uint8_t l4_protocol = tun_buff[9];    //1 = ICMP (ping), 6 = TCP, 17 = UDP, 9 = l4 protocol ID
                    std::cout << "Layer 4 Protocol ID: " << (int)l4_protocol << std::endl;
                }

                std::cout << "Captured packet: " << bytes_read << " bytes | IPv" << ip_version << std::endl;

                //Generates new 24B random nonce at start of UDP_buf
                randombytes_buf(udp_buff, NONCE_LEN);

                unsigned long long ciphertext_len = 0;
                crypto_aead_xchacha20poly1305_ietf_encrypt(
                    udp_buff + NONCE_LEN, &ciphertext_len, tun_buff, 
                    static_cast<unsigned long long>(bytes_read), nullptr, 0, 
                    nullptr, udp_buff, key
                );  //udp_buff is the nonce

                //Encapsulates raw ip packet in UDP and sends to remote addr. 
                //W/ encryption, sends 24B nonce + ciphertext + 16B tag over UDP
                //socket desc, data buffer ptr, data len, transm flags, dest addr struct, addr struct size
                ssize_t bytes_sent = sendto(udp_fd, udp_buff, NONCE_LEN + ciphertext_len, 0, 
                                            reinterpret_cast<struct sockaddr*>(&remote_addr), sizeof(remote_addr));
                if (bytes_sent < 0)
                    perror("Failed to send packets to UDP");
                else
                    std::cout << " -> Encapsulated, encrypted, & sent " << bytes_sent << "B over UDP to "
                    << inet_ntoa(remote_addr.sin_addr) << ":" << ntohs(remote_addr.sin_port) << std::endl;
                        //ntoa (network to ascii)               ntohs (network to host short)
            }
            else if (ready_fd == udp_fd){
                //Inbound (local<-TUN<-UDP<-client)
                struct sockaddr_in peer_addr{}; //len and addr capture sender's ip and port for datagram
                socklen_t peer_len = sizeof(peer_addr);

                //Reads and returns one complete datagram payload into buffer (maintains datagram boundaries unlike tcp)
                ssize_t bytes_received = recvfrom(udp_fd, udp_buff, sizeof(udp_buff), 0,
                                            reinterpret_cast<struct sockaddr*>(&peer_addr), &peer_len);
                
                if (bytes_received < 0){
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        continue;
                    perror("Failed to receive UDP datagram");
                    continue;
                }
                //Drops packets too small to contain nonce + auth tag
                if (bytes_received < static_cast<ssize_t>(NONCE_LEN + TAG_LEN))
                    continue;

                //Decrypts udp_buff into tun_buff
                unsigned long long plain_len = 0;
                if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                    tun_buff, &plain_len, nullptr, udp_buff + NONCE_LEN,
                    static_cast<unsigned long long>(bytes_received - NONCE_LEN),
                    nullptr, 0, udp_buff, key) != 0){
                        std::cerr << "Dropped invalid UDP packet" << std::endl;
                        continue;
                    }
                
                //Inject inner ip packet back into kernel via tun0
                ssize_t written = write(tun_fd, tun_buff, plain_len);
                if (written < 0){
                    //perror("Failed to send packets to kernel via tun");
                    if (errno != EIO)
                        perror("Failed to send packets to kernel via tun");
                }
                    else
                    std::cout << " <- Received " << bytes_received << "B over UDP from "
                            << inet_ntoa(peer_addr.sin_addr) << ":" << ntohs(peer_addr.sin_port)
                            << " & decrypted " << plain_len << "B into TUN" << std::endl;
            }
        }
    }

    close(epoll_fd); //Close epoll event loop
    close(tun_fd);  //Close fd which causes tun to be torn down and remove any routing
    close (udp_fd);  //Close ability for UDP encapsulation and sending

    return 0;
}