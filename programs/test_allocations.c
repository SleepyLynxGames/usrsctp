/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 2026 SleepyLynx Games
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Checks usrsctp_set_allocators() and the reuse of freed memory, by counting
 * the allocations of two connected AF_CONN sockets:
 *
 * - The allocators can only be replaced as a pair, and while the library is not
 *   initialized.
 * - After a warm-up, sending, receiving and acknowledging messages of up to
 *   1140 bytes does not allocate, also if the receiver is another thread. Not
 *   checked with AddressSanitizer or MemorySanitizer, as they disable the
 *   reuse. Fails if the library was built with lower SCTP_ZONE_CACHE_* limits.
 * - Bursts larger than what is kept for reuse arrive intact, and the memory
 *   kept afterwards is bounded.
 * - Binding and connecting fail cleanly without memory for the address.
 * - Sending fails cleanly when a cluster or its reference count cannot be
 *   allocated, and works again afterwards.
 * - Messages sent and received by several threads at once arrive intact.
 * - After usrsctp_finish(), everything has been freed, with the function
 *   matching the one it was allocated with.
 *
 * Usage: test_allocations
 */

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <usrsctp.h>

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_HWADDRESS__)
#define NO_REUSE
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(hwaddress_sanitizer) || __has_feature(memory_sanitizer)
#define NO_REUSE
#endif
#endif

#define PORT 5000
#define MAX_PACKETS 8192
#define MAX_PACKET_SIZE 2048
#define MAX_MESSAGE_SIZE 1140
#define WARM_UP_ROUNDS 100
#define WARM_UP_BACKLOG 32
#define STEADY_MESSAGES 5000
#define BURST_MESSAGES 1500
#define THREAD_MESSAGES 20000
#define KEPT_LIMIT (1024 * 1024)
#define TIMEOUT_MS 30000
#define HEADER_SIZE 16 /* keeps the alignment of malloc() */
#define HEADER_MAGIC 0x5c7ba110u

struct header {
	uint32_t magic;
	uint32_t size;
};

struct endpoint {
	struct endpoint *peer;
	struct socket *sock;
	pthread_mutex_t mutex;
	unsigned int head, count;
	size_t length[MAX_PACKETS];
	char packets[MAX_PACKETS][MAX_PACKET_SIZE]; /* to be delivered to this endpoint */
	unsigned int sent, received;
};

static struct endpoint endpoint_a, endpoint_b;
static atomic_ulong allocations;
static atomic_long live_blocks, live_bytes;
static atomic_int threads_running;
static atomic_int receiver_turn;
static atomic_size_t failing_size; /* allocations of this size fail, 0 for none */
static atomic_ulong failed_allocations;

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
		exit(EXIT_FAILURE); \
	} \
} while (0)

static void *
counting_malloc(size_t size)
{
	struct header *header;

	if (size != 0 && size == atomic_load(&failing_size)) {
		atomic_fetch_add(&failed_allocations, 1);
		return (0);
	}
	header = malloc(HEADER_SIZE + size);
	if (header == 0) {
		return (0);
	}
	header->magic = HEADER_MAGIC;
	header->size = (uint32_t)size;
	/* Nothing may rely on zeroed memory */
	memset((char *)header + HEADER_SIZE, 0xa5, size);
	atomic_fetch_add(&allocations, 1);
	atomic_fetch_add(&live_blocks, 1);
	atomic_fetch_add(&live_bytes, (long)size);
	return ((char *)header + HEADER_SIZE);
}

static void
counting_free(void *ptr)
{
	struct header *header;

	CHECK(ptr != 0);
	header = (struct header *)((char *)ptr - HEADER_SIZE);
	CHECK(header->magic == HEADER_MAGIC);
	header->magic = 0;
	atomic_fetch_sub(&live_blocks, 1);
	atomic_fetch_sub(&live_bytes, (long)header->size);
	free(header);
}

/* Each endpoint uses its own address for both ends, so addr is the sender */
static int
conn_output(void *addr, void *buffer, size_t length, uint8_t tos, uint8_t set_df)
{
	struct endpoint *to = ((struct endpoint *)addr)->peer;
	unsigned int i;

	(void)tos;
	(void)set_df;
	CHECK(length <= MAX_PACKET_SIZE);
	pthread_mutex_lock(&to->mutex);
	/* A full queue loses the packet, and SCTP retransmits it */
	if (to->count < MAX_PACKETS) {
		i = (to->head + to->count) % MAX_PACKETS;
		memcpy(to->packets[i], buffer, length);
		to->length[i] = length;
		to->count++;
	}
	pthread_mutex_unlock(&to->mutex);
	return (0);
}

static int
deliver(struct endpoint *ep)
{
	char packet[MAX_PACKET_SIZE];
	size_t length;
	int n = 0;

	for (;;) {
		pthread_mutex_lock(&ep->mutex);
		if (ep->count == 0) {
			pthread_mutex_unlock(&ep->mutex);
			return (n);
		}
		length = ep->length[ep->head];
		memcpy(packet, ep->packets[ep->head], length);
		ep->head = (ep->head + 1) % MAX_PACKETS;
		ep->count--;
		pthread_mutex_unlock(&ep->mutex);
		usrsctp_conninput(ep, packet, length, 0);
		n++;
	}
}

static void
open_socket(struct endpoint *ep)
{
	struct sockaddr_conn sconn;
	const int on = 1;

	ep->sock = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, 0, 0, 0, 0);
	CHECK(ep->sock != 0);
	CHECK(usrsctp_set_non_blocking(ep->sock, 1) == 0);
	CHECK(usrsctp_setsockopt(ep->sock, IPPROTO_SCTP, SCTP_NODELAY, &on, sizeof(on)) == 0);
	CHECK(usrsctp_setsockopt(ep->sock, IPPROTO_SCTP, SCTP_RECVRCVINFO, &on, sizeof(on)) == 0);
	memset(&sconn, 0, sizeof(sconn));
	sconn.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	sconn.sconn_len = sizeof(sconn);
#endif
	sconn.sconn_port = htons(PORT);
	sconn.sconn_addr = ep;
	CHECK(usrsctp_bind(ep->sock, (struct sockaddr *)&sconn, sizeof(sconn)) == 0);
	CHECK(usrsctp_connect(ep->sock, (struct sockaddr *)&sconn, sizeof(sconn)) == 0 || errno == EINPROGRESS);
}

static int
established(struct endpoint *ep)
{
	struct sctp_status status;
	socklen_t len = (socklen_t)sizeof(status);

	return (usrsctp_getsockopt(ep->sock, IPPROTO_SCTP, SCTP_STATUS, &status, &len) == 0 &&
	        status.sstat_state == SCTP_ESTABLISHED);
}

/* The size and the content of a message follow from its number */
static size_t
fill_message(char *message, unsigned int number, size_t size)
{
	size_t i;

	if (size == 0) {
		size = 4 + (number * 7919u) % (MAX_MESSAGE_SIZE - 3);
	}
	for (i = 0; i < size; i++) {
		message[i] = (char)((number >> (8 * (i % 4))) + i / 4);
	}
	return (size);
}

/* A size of 0 varies it. Returns 0 if the send buffer is full. */
static int
send_message(struct endpoint *ep, size_t size)
{
	char message[MAX_MESSAGE_SIZE];
	struct sctp_sndinfo sndinfo;
	ssize_t n;

	size = fill_message(message, ep->sent, size);
	memset(&sndinfo, 0, sizeof(sndinfo));
	n = usrsctp_sendv(ep->sock, message, size, 0, 0, &sndinfo, (socklen_t)sizeof(sndinfo), SCTP_SENDV_SNDINFO, 0);
	if (n < 0) {
		CHECK(errno == EWOULDBLOCK || errno == EAGAIN);
		return (0);
	}
	CHECK((size_t)n == size);
	ep->sent++;
	return (1);
}

/* Returns the number of messages received */
static int
receive_messages(struct endpoint *ep, size_t size)
{
	char message[MAX_MESSAGE_SIZE + 1], expected[MAX_MESSAGE_SIZE];
	struct sctp_rcvinfo rcvinfo;
	socklen_t fromlen, infolen;
	unsigned int infotype;
	size_t expected_size;
	ssize_t n;
	int flags, received = 0;

	for (;;) {
		fromlen = 0;
		infolen = (socklen_t)sizeof(rcvinfo);
		infotype = 0;
		flags = 0;
		n = usrsctp_recvv(ep->sock, message, sizeof(message), 0, &fromlen, &rcvinfo, &infolen, &infotype, &flags);
		if (n < 0) {
			CHECK(errno == EWOULDBLOCK || errno == EAGAIN);
			return (received);
		}
		CHECK((flags & MSG_EOR) && !(flags & MSG_NOTIFICATION));
		expected_size = fill_message(expected, ep->received, size);
		CHECK((size_t)n == expected_size);
		CHECK(memcmp(message, expected, expected_size) == 0);
		ep->received++;
		received++;
	}
}

/* Sends backlog messages in both directions before delivering any, rounds times */
static void
exchange_messages(unsigned int rounds, unsigned int backlog, size_t size)
{
	unsigned int i, k;
	int ms;

	for (i = 0; i < rounds; i++) {
		for (k = 0; k < backlog; k++) {
			CHECK(send_message(&endpoint_a, size));
			CHECK(send_message(&endpoint_b, size));
		}
		for (ms = 0; ; ms++) {
			while (deliver(&endpoint_a) + deliver(&endpoint_b) > 0 && backlog > 1)
				;
			receive_messages(&endpoint_a, size);
			receive_messages(&endpoint_b, size);
			if (endpoint_a.received == endpoint_b.sent && endpoint_b.received == endpoint_a.sent) {
				break;
			}
			/* The rest waits for a delayed acknowledgement */
			CHECK(ms < TIMEOUT_MS);
			usleep(1000);
		}
	}
	CHECK(endpoint_a.received == endpoint_b.sent);
	CHECK(endpoint_b.received == endpoint_a.sent);
}

static void
test_steady(void)
{
	static const size_t sizes[] = { 1, 100, 1000, MAX_MESSAGE_SIZE, 0 };
	unsigned long before, after;
	size_t i;

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		/*
		 * The library keeps as much as was in use at the same time. The
		 * backlog leaves room for a timer firing while measuring.
		 */
		exchange_messages(WARM_UP_ROUNDS, WARM_UP_BACKLOG, sizes[i]);
		before = atomic_load(&allocations);
		exchange_messages(STEADY_MESSAGES, 1, sizes[i]);
		after = atomic_load(&allocations);
		if (sizes[i] == 0) {
			printf("Steady, varying size:");
		} else {
			printf("Steady, %4zu bytes:  ", sizes[i]);
		}
		printf(" %lu allocations for %d messages\n", after - before, 2 * STEADY_MESSAGES);
#if !defined(NO_REUSE)
		CHECK(after == before);
#endif
	}
}

/* Receives on endpoint_b whenever it is its turn */
static void *
receiver_thread(void *arg)
{
	(void)arg;
	while (atomic_load(&threads_running)) {
		if (atomic_load(&receiver_turn)) {
			deliver(&endpoint_b);
			receive_messages(&endpoint_b, 0);
			atomic_store(&receiver_turn, 0);
		} else {
			sched_yield();
		}
	}
	return (0);
}

static void
send_to_receiver(unsigned int rounds, unsigned int backlog)
{
	unsigned int i, k;
	int ms;

	for (i = 0; i < rounds; i++) {
		for (k = 0; k < backlog; k++) {
			CHECK(send_message(&endpoint_a, 0));
		}
		for (ms = 0; ; ms++) {
			atomic_store(&receiver_turn, 1);
			while (atomic_load(&receiver_turn)) {
				sched_yield();
			}
			deliver(&endpoint_a);
			if (endpoint_b.received == endpoint_a.sent) {
				break;
			}
			CHECK(ms < TIMEOUT_MS);
			if (ms > 10) {
				usleep(1000);
			}
		}
	}
}

/* One thread allocates what the other one frees */
static void
test_steady_threads(void)
{
	pthread_t receiver;
	unsigned long before, after;

	atomic_store(&receiver_turn, 0);
	atomic_store(&threads_running, 1);
	CHECK(pthread_create(&receiver, 0, receiver_thread, 0) == 0);
	send_to_receiver(WARM_UP_ROUNDS, WARM_UP_BACKLOG);
	before = atomic_load(&allocations);
	send_to_receiver(STEADY_MESSAGES, 1);
	after = atomic_load(&allocations);
	atomic_store(&threads_running, 0);
	pthread_join(receiver, 0);
	printf("Steady, two threads:  %lu allocations for %d messages\n", after - before, STEADY_MESSAGES);
#if !defined(NO_REUSE)
	CHECK(after == before);
#endif
}

static void
test_burst(void)
{
	long before, peak, kept;
	int round, ms;

	before = atomic_load(&live_bytes);
	peak = before;
	for (round = 0; round < 3; round++) {
		while (endpoint_a.sent - endpoint_b.received < BURST_MESSAGES) {
			CHECK(send_message(&endpoint_a, 0));
		}
		if (atomic_load(&live_bytes) > peak) {
			peak = atomic_load(&live_bytes);
		}
		for (ms = 0; endpoint_b.received != endpoint_a.sent; ms++) {
			CHECK(ms < TIMEOUT_MS);
			while (deliver(&endpoint_b) + deliver(&endpoint_a) + receive_messages(&endpoint_b, 0) > 0)
				;
			usleep(1000);
		}
	}
	/* Let the last messages be acknowledged */
	for (ms = 0; ms < 500; ms++) {
		deliver(&endpoint_a);
		deliver(&endpoint_b);
		usleep(1000);
	}
	kept = atomic_load(&live_bytes);
	printf("Burst of %d messages: %ld bytes allocated before, %ld at the peak, %ld after\n",
	       BURST_MESSAGES, before, peak, kept);
	CHECK(peak > kept);
	CHECK(kept - before < KEPT_LIMIT);
}

static void
test_failure(void)
{
	/* A cluster, and its reference count in the smallest element of a zone */
	static const size_t sizes[] = { 2048, sizeof(void *) };
	struct sockaddr_conn sconn;
	char message[MAX_MESSAGE_SIZE];
	unsigned long before;
	unsigned int accepted;
	size_t i;
	ssize_t n;
	int ms;

	memset(&sconn, 0, sizeof(sconn));
	atomic_store(&failing_size, sizeof(sconn));
	CHECK(usrsctp_bind(endpoint_a.sock, (struct sockaddr *)&sconn, sizeof(sconn)) == -1 && errno == ENOMEM);
	CHECK(usrsctp_connect(endpoint_a.sock, (struct sockaddr *)&sconn, sizeof(sconn)) == -1 && errno == ENOMEM);
	atomic_store(&failing_size, 0);

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		before = atomic_load(&failed_allocations);
		atomic_store(&failing_size, sizes[i]);
		/* Nothing is delivered, so this uses up what is kept for reuse */
		for (accepted = 0; ; accepted++) {
			CHECK(accepted < BURST_MESSAGES);
			fill_message(message, endpoint_a.sent, MAX_MESSAGE_SIZE);
			n = usrsctp_sendv(endpoint_a.sock, message, MAX_MESSAGE_SIZE, 0, 0, 0, 0, SCTP_SENDV_NOINFO, 0);
			if (n < 0) {
				break;
			}
			CHECK(n == MAX_MESSAGE_SIZE);
			endpoint_a.sent++;
		}
		CHECK(errno == EFAULT);
		CHECK(atomic_load(&failed_allocations) > before);
		atomic_store(&failing_size, 0);
		/* What was accepted arrives, and so does what is sent from now on */
		CHECK(send_message(&endpoint_a, MAX_MESSAGE_SIZE));
		for (ms = 0; endpoint_b.received != endpoint_a.sent; ms++) {
			CHECK(ms < TIMEOUT_MS);
			while (deliver(&endpoint_b) + deliver(&endpoint_a) + receive_messages(&endpoint_b, MAX_MESSAGE_SIZE) > 0)
				;
			usleep(1000);
		}
		printf("Failing %4zu bytes:   send refused after %u messages, all of them arrived\n", sizes[i], accepted);
	}
}

static void *
send_thread(void *arg)
{
	struct endpoint *ep = arg;
	unsigned int end = ep->sent + THREAD_MESSAGES;

	while (ep->sent != end) {
		if (!send_message(ep, 0)) {
			usleep(100);
		}
	}
	return (0);
}

static void *
deliver_thread(void *arg)
{
	while (atomic_load(&threads_running)) {
		if (deliver(arg) == 0) {
			usleep(100);
		}
	}
	return (0);
}

static void
test_threads(void)
{
	pthread_t senders[2], deliverers[2];
	unsigned int end_a, end_b;
	int ms;

	end_a = endpoint_a.received + THREAD_MESSAGES;
	end_b = endpoint_b.received + THREAD_MESSAGES;
	atomic_store(&threads_running, 1);
	CHECK(pthread_create(&deliverers[0], 0, deliver_thread, &endpoint_a) == 0);
	CHECK(pthread_create(&deliverers[1], 0, deliver_thread, &endpoint_b) == 0);
	CHECK(pthread_create(&senders[0], 0, send_thread, &endpoint_a) == 0);
	CHECK(pthread_create(&senders[1], 0, send_thread, &endpoint_b) == 0);
	for (ms = 0; endpoint_a.received != end_a || endpoint_b.received != end_b; ) {
		if (receive_messages(&endpoint_a, 0) + receive_messages(&endpoint_b, 0) > 0) {
			ms = 0;
		} else {
			CHECK(ms++ < TIMEOUT_MS);
			usleep(1000);
		}
	}
	pthread_join(senders[0], 0);
	pthread_join(senders[1], 0);
	atomic_store(&threads_running, 0);
	pthread_join(deliverers[0], 0);
	pthread_join(deliverers[1], 0);
	printf("Threads: %d messages arrived intact\n", 2 * THREAD_MESSAGES);
}

static void
finish(void)
{
	int ms;

	for (ms = 0; usrsctp_finish() != 0; ms++) {
		CHECK(ms < TIMEOUT_MS);
		deliver(&endpoint_a);
		deliver(&endpoint_b);
		usleep(1000);
	}
}

static void
run(void)
{
	struct linger linger;
	int ms;

	usrsctp_init(0, conn_output, 0);
	errno = 0;
	CHECK(usrsctp_set_allocators(0, 0) == -1 && errno == EBUSY);
	usrsctp_sysctl_set_sctp_ecn_enable(0);
	usrsctp_sysctl_set_sctp_sendspace(4 * 1024 * 1024);
	usrsctp_sysctl_set_sctp_recvspace(4 * 1024 * 1024);

	endpoint_a.peer = &endpoint_b;
	endpoint_b.peer = &endpoint_a;
	endpoint_a.count = endpoint_b.count = 0;
	endpoint_a.sent = endpoint_b.sent = 0;
	endpoint_a.received = endpoint_b.received = 0;
	usrsctp_register_address(&endpoint_a);
	usrsctp_register_address(&endpoint_b);
	open_socket(&endpoint_a);
	open_socket(&endpoint_b);
	for (ms = 0; !established(&endpoint_a) || !established(&endpoint_b); ms++) {
		CHECK(ms < TIMEOUT_MS);
		deliver(&endpoint_a);
		deliver(&endpoint_b);
		usleep(1000);
	}

	test_steady();
	test_steady_threads();
	test_burst();
	test_failure();
	test_threads();

	linger.l_onoff = 1;
	linger.l_linger = 0;
	usrsctp_setsockopt(endpoint_a.sock, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
	usrsctp_setsockopt(endpoint_b.sock, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
	usrsctp_close(endpoint_a.sock);
	usrsctp_close(endpoint_b.sock);
	usrsctp_deregister_address(&endpoint_a);
	usrsctp_deregister_address(&endpoint_b);
	finish();
}

int
main(void)
{
	unsigned long before;
	int i;

	setvbuf(stdout, 0, _IONBF, 0);
	pthread_mutex_init(&endpoint_a.mutex, 0);
	pthread_mutex_init(&endpoint_b.mutex, 0);

	errno = 0;
	CHECK(usrsctp_set_allocators(counting_malloc, 0) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(usrsctp_set_allocators(0, counting_free) == -1 && errno == EINVAL);
	CHECK(usrsctp_set_allocators(counting_malloc, counting_free) == 0);

	/* The second run checks that the library can be initialized again */
	for (i = 0; i < 2; i++) {
		run();
		CHECK(atomic_load(&allocations) > 0);
		printf("Finished: %ld blocks not freed\n", atomic_load(&live_blocks));
		CHECK(atomic_load(&live_blocks) == 0);
	}

	CHECK(usrsctp_set_allocators(0, 0) == 0);
	before = atomic_load(&allocations);
	usrsctp_init(0, conn_output, 0);
	finish();
	CHECK(atomic_load(&allocations) == before);

	printf("All checks passed\n");
	return (EXIT_SUCCESS);
}
