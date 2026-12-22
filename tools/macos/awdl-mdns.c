/*
 * awdl-mdns: browse or register DNS-SD on macOS's AWDL interface.
 *
 * mDNSResponder only asks AWDL about a service when the client passes
 * kDNSServiceFlagsIncludeAWDL (0x100000), and `dns-sd` has no option for it.
 * This is the smallest client that does, using the public DNS-SD API in
 * libSystem, no root and no private entitlements:
 *
 *   cc -O2 -o awdl-mdns tools/macos/awdl-mdns.c
 *
 *   ./awdl-mdns browse _openawdl-test._tcp --seconds 60
 *   ./awdl-mdns register "Mac test" _openawdl-test._tcp 12345 --seconds 300 -- ver=1 path=/
 *
 * Browse prints PTR, SRV, TXT and AAAA (and A) results with the interface
 * index and name; only awdl0 results are shown unless --all is given.
 * Register advertises one service on all interfaces including AWDL.
 */

#include <arpa/inet.h>
#include <dns_sd.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_SERVICES 32
#define MAX_TXT 256
#define AWDL_NAME "awdl0"

static volatile sig_atomic_t g_stop;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static const char *if_name(uint32_t index, char *buf, size_t len) {
    if (index == 0 || if_indextoname(index, buf) == NULL) {
        snprintf(buf, len, "?");
    }
    return buf;
}

/* One resolve/address pair per browsed instance. */
struct service {
    int used;
    uint32_t ifindex;
    char name[256];
    DNSServiceRef resolve;
    DNSServiceRef address;
};

static struct service g_services[MAX_SERVICES];
static double g_start;
static int g_awdl_index;
static int g_show_all;

static void addr_cb(DNSServiceRef ref, DNSServiceFlags flags, uint32_t ifindex,
                    DNSServiceErrorType err, const char *hostname,
                    const struct sockaddr *address, uint32_t ttl, void *ctx) {
    (void)ref;
    (void)flags;
    (void)ctx;
    char ifbuf[IF_NAMESIZE];
    if (err != kDNSServiceErr_NoError) {
        fprintf(stderr, "address error %d for %s\n", err, hostname);
        return;
    }
    if (address->sa_family == AF_INET6) {
        char text[INET6_ADDRSTRLEN];
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)address;
        if (inet_ntop(AF_INET6, &a->sin6_addr, text, sizeof text) == NULL) {
            return;
        }
        printf("+%7.3fs AAAA if=%u(%s) %s -> %s ttl=%u\n", now_s() - g_start,
               ifindex, if_name(ifindex, ifbuf, sizeof ifbuf), hostname, text,
               ttl);
    } else if (address->sa_family == AF_INET) {
        char text[INET_ADDRSTRLEN];
        const struct sockaddr_in *a = (const struct sockaddr_in *)address;
        if (inet_ntop(AF_INET, &a->sin_addr, text, sizeof text) == NULL) {
            return;
        }
        printf("+%7.3fs A    if=%u(%s) %s -> %s ttl=%u\n", now_s() - g_start,
               ifindex, if_name(ifindex, ifbuf, sizeof ifbuf), hostname, text,
               ttl);
    }
    fflush(stdout);
}

static void resolve_cb(DNSServiceRef ref, DNSServiceFlags flags, uint32_t ifindex,
                       DNSServiceErrorType err, const char *fullname,
                       const char *hosttarget, uint16_t port, uint16_t txt_len,
                       const unsigned char *txt, void *ctx) {
    (void)ref;
    (void)flags;
    struct service *svc = ctx;
    char ifbuf[IF_NAMESIZE];
    if (err != kDNSServiceErr_NoError) {
        fprintf(stderr, "resolve error %d for %s\n", err, fullname);
        return;
    }
    printf("+%7.3fs SRV  if=%u(%s) %s -> %s:%u ttl=120\n", now_s() - g_start,
           ifindex, if_name(ifindex, ifbuf, sizeof ifbuf), fullname, hosttarget,
           ntohs(port));
    /* TXT: length-prefixed strings. */
    uint16_t off = 0;
    while (off < txt_len) {
        uint8_t n = txt[off];
        if (n == 0 || off + 1 + n > txt_len) {
            break;
        }
        printf("+%7.3fs TXT  if=%u(%s) %s -> \"%.*s\"\n", now_s() - g_start,
               ifindex, if_name(ifindex, ifbuf, sizeof ifbuf), fullname, n,
               (const char *)(txt + off + 1));
        if (n >= 6 && memcmp(txt + off + 1, "flags=", 6) == 0) {
            long value = strtol((const char *)(txt + off + 1) + 6, NULL, 10);
            printf("             flags=%ld (0x%lx)\n", value, value);
        }
        off = (uint16_t)(off + 1 + n);
    }
    /* Follow the SRV target for an address on the same link. */
    if (svc->address == NULL) {
        DNSServiceErrorType e = DNSServiceGetAddrInfo(
            &svc->address, 0, ifindex, kDNSServiceProtocol_IPv6, hosttarget,
            addr_cb, svc);
        if (e != kDNSServiceErr_NoError) {
            svc->address = NULL;
            fprintf(stderr, "getaddrinfo error %d for %s\n", e, hosttarget);
        }
    }
    fflush(stdout);
}

static void browse_cb(DNSServiceRef ref, DNSServiceFlags flags, uint32_t ifindex,
                      DNSServiceErrorType err, const char *name,
                      const char *type, const char *domain, void *ctx) {
    (void)ref;
    (void)ctx;
    char ifbuf[IF_NAMESIZE];
    if (err != kDNSServiceErr_NoError) {
        fprintf(stderr, "browse error %d\n", err);
        return;
    }
    if (!g_show_all && g_awdl_index != 0 && (int)ifindex != g_awdl_index) {
        return;
    }
    if (!(flags & kDNSServiceFlagsAdd)) {
        printf("+%7.3fs DEL  if=%u(%s) %s%s%s\n", now_s() - g_start, ifindex,
               if_name(ifindex, ifbuf, sizeof ifbuf), name, type, domain);
        fflush(stdout);
        return;
    }
    struct service *svc = NULL;
    for (int i = 0; i < MAX_SERVICES; i++) {
        if (!g_services[i].used) {
            svc = &g_services[i];
            break;
        }
    }
    if (svc == NULL) {
        fprintf(stderr, "too many instances; not resolving %s\n", name);
        return;
    }
    memset(svc, 0, sizeof *svc);
    svc->used = 1;
    svc->ifindex = ifindex;
    snprintf(svc->name, sizeof svc->name, "%s%s%s", name, type, domain);
    printf("+%7.3fs PTR  if=%u(%s) %s typ=%s%s\n", now_s() - g_start, ifindex,
           if_name(ifindex, ifbuf, sizeof ifbuf), name, type, domain);
    DNSServiceErrorType e = DNSServiceResolve(&svc->resolve, 0, ifindex, name,
                                              type, domain, resolve_cb, svc);
    if (e != kDNSServiceErr_NoError) {
        svc->used = 0;
        fprintf(stderr, "resolve start error %d for %s\n", e, name);
    }
    fflush(stdout);
}

static int usage(void) {
    fprintf(stderr,
            "usage: awdl-mdns browse <type> [--seconds N] [--all]\n"
            "       awdl-mdns register <name> <type> <port> [--seconds N] "
            "[-- TXT...]\n"
            "type is e.g. _openawdl-test._tcp; TXT strings are key=value\n");
    return 2;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        return usage();
    }
    const char *mode = argv[1];
    int seconds = 30;
    int txt_at = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            seconds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--all") == 0) {
            g_show_all = 1;
        } else if (strcmp(argv[i], "--") == 0) {
            txt_at = i + 1;
            break;
        }
    }
    if (seconds <= 0) {
        fprintf(stderr, "--seconds must be positive\n");
        return 2;
    }
    g_awdl_index = (int)if_nametoindex(AWDL_NAME);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    g_start = now_s();

    DNSServiceRef main_ref = NULL;
    DNSServiceErrorType err;

    if (strcmp(mode, "browse") == 0) {
        const char *type = argv[2];
        err = DNSServiceBrowse(&main_ref, kDNSServiceFlagsIncludeAWDL,
                               kDNSServiceInterfaceIndexAny, type, NULL,
                               browse_cb, NULL);
        if (err != kDNSServiceErr_NoError) {
            fprintf(stderr, "browse: error %d\n", err);
            return 1;
        }
        printf("browse %s with kDNSServiceFlagsIncludeAWDL; awdl0 index %d%s\n",
               type, g_awdl_index, g_awdl_index == 0 ? " (absent)" : "");
    } else if (strcmp(mode, "register") == 0) {
        if (argc < 5) {
            return usage();
        }
        const char *name = argv[2];
        const char *type = argv[3];
        int port = atoi(argv[4]);
        if (port <= 0 || port > 65535) {
            fprintf(stderr, "port must be 1..65535\n");
            return 2;
        }
        unsigned char txt[MAX_TXT];
        uint16_t txt_len = 0;
        if (txt_at > 0) {
            for (int i = txt_at; i < argc; i++) {
                size_t n = strlen(argv[i]);
                if (n == 0 || n > 255 || txt_len + 1 + n > sizeof txt) {
                    fprintf(stderr, "bad TXT string %s\n", argv[i]);
                    return 2;
                }
                txt[txt_len++] = (unsigned char)n;
                memcpy(txt + txt_len, argv[i], n);
                txt_len = (uint16_t)(txt_len + n);
            }
        }
        err = DNSServiceRegister(&main_ref, kDNSServiceFlagsIncludeAWDL,
                                 kDNSServiceInterfaceIndexAny, name, type, NULL,
                                 NULL, htons((uint16_t)port), txt_len,
                                 txt_len ? txt : NULL, NULL, NULL);
        if (err != kDNSServiceErr_NoError) {
            fprintf(stderr, "register: error %d\n", err);
            return 1;
        }
        printf("registered \"%s\" %s port %d with kDNSServiceFlagsIncludeAWDL\n",
               name, type, port);
    } else {
        return usage();
    }

    int fd = DNSServiceRefSockFD(main_ref);
    if (fd < 0) {
        fprintf(stderr, "DNSServiceRefSockFD failed\n");
        return 1;
    }

    double deadline = g_start + seconds;
    while (!g_stop && now_s() < deadline) {
        struct pollfd fds[1 + 2 * MAX_SERVICES];
        int n = 0;
        fds[n].fd = fd;
        fds[n].events = POLLIN;
        n++;
        for (int i = 0; i < MAX_SERVICES; i++) {
            if (!g_services[i].used) {
                continue;
            }
            int rfd = g_services[i].resolve ? DNSServiceRefSockFD(g_services[i].resolve) : -1;
            int afd = g_services[i].address ? DNSServiceRefSockFD(g_services[i].address) : -1;
            if (rfd >= 0) {
                fds[n].fd = rfd;
                fds[n].events = POLLIN;
                n++;
            }
            if (afd >= 0) {
                fds[n].fd = afd;
                fds[n].events = POLLIN;
                n++;
            }
        }
        int wait_ms = (int)((deadline - now_s()) * 1000.0);
        if (wait_ms > 1000) {
            wait_ms = 1000;
        }
        if (wait_ms < 0) {
            wait_ms = 0;
        }
        int ready = poll(fds, (nfds_t)n, wait_ms);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("poll");
            break;
        }
        if (ready == 0) {
            continue;
        }
        if (fds[0].revents & POLLIN) {
            DNSServiceProcessResult(main_ref);
        }
        for (int i = 0; i < MAX_SERVICES; i++) {
            if (!g_services[i].used) {
                continue;
            }
            if (g_services[i].resolve &&
                DNSServiceRefSockFD(g_services[i].resolve) >= 0) {
                struct pollfd p = {.fd = DNSServiceRefSockFD(g_services[i].resolve),
                                   .events = POLLIN};
                if (poll(&p, 1, 0) > 0 && (p.revents & POLLIN)) {
                    DNSServiceProcessResult(g_services[i].resolve);
                }
            }
            if (g_services[i].address &&
                DNSServiceRefSockFD(g_services[i].address) >= 0) {
                struct pollfd p = {.fd = DNSServiceRefSockFD(g_services[i].address),
                                   .events = POLLIN};
                if (poll(&p, 1, 0) > 0 && (p.revents & POLLIN)) {
                    DNSServiceProcessResult(g_services[i].address);
                }
            }
        }
    }

    for (int i = 0; i < MAX_SERVICES; i++) {
        if (g_services[i].resolve) {
            DNSServiceRefDeallocate(g_services[i].resolve);
        }
        if (g_services[i].address) {
            DNSServiceRefDeallocate(g_services[i].address);
        }
    }
    DNSServiceRefDeallocate(main_ref);
    printf("done after %.3fs\n", now_s() - g_start);
    return 0;
}
