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
 * The replaceable allocator behind all allocations of the library, and the
 * free lists behind SCTP_ZONE_GET() and SCTP_ZONE_FREE().
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/sctp_os.h>
#include <netinet/sctp_pcb.h>

/*
 * Free lists hide a use after free from AddressSanitizer and the use of
 * uninitialized memory from MemorySanitizer.
 */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_HWADDRESS__)
#define SCTP_ZONE_NO_CACHE
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(hwaddress_sanitizer) || __has_feature(memory_sanitizer)
#define SCTP_ZONE_NO_CACHE
#endif
#endif

/* Both 0 to use malloc() and free() */
static void *(*malloc_function)(size_t) = 0;
static void (*free_function)(void *) = 0;

int
usrsctp_set_allocators(void *(*malloc_func)(size_t size), void (*free_func)(void *ptr))
{
	if ((malloc_func == 0) != (free_func == 0)) {
		errno = EINVAL;
		return (-1);
	}
	if (SCTP_BASE_VAR(sctp_pcb_initialized) != 0) {
		errno = EBUSY;
		return (-1);
	}
	malloc_function = malloc_func;
	free_function = free_func;
	return (0);
}

void *
sctp_userspace_malloc(size_t size)
{
	if (malloc_function != 0) {
		return (malloc_function(size));
	}
	return (malloc(size));
}

void *
sctp_userspace_calloc(size_t count, size_t size)
{
	void *ptr;

	if ((size != 0) && (count > SIZE_MAX / size)) {
		return (0);
	}
	ptr = sctp_userspace_malloc(count * size);
	if (ptr != 0) {
		memset(ptr, 0, count * size);
	}
	return (ptr);
}

void
sctp_userspace_free(void *ptr)
{
	if (ptr == 0) {
		return;
	}
	if (free_function != 0) {
		free_function(ptr);
	} else {
		free(ptr);
	}
}

#if defined(SCTP_SIMPLE_ALLOCATOR)
#if defined(_WIN32)
#define LIST_LOCK_INIT(list)	InitializeCriticalSection(&(list)->mtx)
#define LIST_LOCK_DESTROY(list)	DeleteCriticalSection(&(list)->mtx)
#define LIST_LOCK(list)		EnterCriticalSection(&(list)->mtx)
#define LIST_UNLOCK(list)	LeaveCriticalSection(&(list)->mtx)
#else
#define LIST_LOCK_INIT(list)	(void)pthread_mutex_init(&(list)->mtx, 0)
#define LIST_LOCK_DESTROY(list)	(void)pthread_mutex_destroy(&(list)->mtx)
#define LIST_LOCK(list)		(void)pthread_mutex_lock(&(list)->mtx)
#define LIST_UNLOCK(list)	(void)pthread_mutex_unlock(&(list)->mtx)
#endif

/* The count is written with the lock held, but also read without it. */
#if defined(_MSC_VER)
#define THREAD_LOCAL __declspec(thread)
#define COUNT_LOAD(list)	(*(volatile unsigned int *)&(list)->count)
#define COUNT_STORE(list, value) (*(volatile unsigned int *)&(list)->count = (value))
#else
#define THREAD_LOCAL __thread
#define COUNT_LOAD(list)	__atomic_load_n(&(list)->count, __ATOMIC_RELAXED)
#define COUNT_STORE(list, value) __atomic_store_n(&(list)->count, (value), __ATOMIC_RELAXED)
#endif

/*
 * With a single list per zone, threads handling different associations would
 * wait for each other. Each thread therefore prefers one of several lists, and
 * uses the others only if its own is empty or full.
 */
#define ZONE_LISTS 8
#define ZONE_BATCH 16 /* the number of elements to take from another list */

struct sctp_zone_list {
	userland_mutex_t mtx;
	void *head; /* a free element holds the pointer to the next one */
	unsigned int count;
	char padding[128]; /* keeps the lists in different cache lines, up to 128 bytes on Apple Silicon */
};

static unsigned int
sctp_zone_list_index(void)
{
	static int threads = 0;
	static THREAD_LOCAL unsigned int number = 0; /* 0 if not assigned yet */

	if (number == 0) {
		number = 1 + (unsigned int)atomic_fetchadd_int(&threads, 1) % ZONE_LISTS;
	}
	return (number - 1);
}

/* Takes up to max elements, linked to each other. */
static void *
sctp_zone_list_take(struct sctp_zone_list *list, unsigned int max)
{
	void *first, *last;
	unsigned int n;

	if (COUNT_LOAD(list) == 0) {
		return (0);
	}
	LIST_LOCK(list);
	first = list->head;
	if (first != 0) {
		last = first;
		for (n = 1; (n < max) && (*(void **)last != 0); n++) {
			last = *(void **)last;
		}
		list->head = *(void **)last;
		*(void **)last = 0;
		COUNT_STORE(list, list->count - n);
	}
	LIST_UNLOCK(list);
	return (first);
}

/* Returns 0 if the list is full. */
static int
sctp_zone_list_put(struct sctp_zone_list *list, void *element, unsigned int limit)
{
	int done = 0;

	if (COUNT_LOAD(list) >= limit) {
		return (0);
	}
	LIST_LOCK(list);
	if (list->count < limit) {
		*(void **)element = list->head;
		list->head = element;
		COUNT_STORE(list, list->count + 1);
		done = 1;
	}
	LIST_UNLOCK(list);
	return (done);
}

void
sctp_zone_init(struct sctp_zone *zone, size_t size)
{
	zone->size = (size < sizeof(void *)) ? sizeof(void *) : size;
	zone->lists = 0;
	zone->list_limit = 0;
}

/*
 * Keep up to limit freed elements for reuse, rounded down to a multiple of
 * ZONE_LISTS. Must be called before the zone is used. Without it, a zone is
 * plain malloc() and free().
 */
void
sctp_zone_set_cache(struct sctp_zone *zone, unsigned int limit)
{
#if defined(SCTP_ZONE_NO_CACHE)
	(void)zone;
	(void)limit;
#else
	unsigned int i;

	if (limit < ZONE_LISTS) {
		return;
	}
	zone->lists = sctp_userspace_calloc(ZONE_LISTS, sizeof(struct sctp_zone_list));
	if (zone->lists == 0) {
		return;
	}
	for (i = 0; i < ZONE_LISTS; i++) {
		LIST_LOCK_INIT(&zone->lists[i]);
	}
	zone->list_limit = limit / ZONE_LISTS;
#endif
}

/* As with malloc(), the content of the element is undefined. */
void *
sctp_zone_get(struct sctp_zone *zone)
{
	void *element, *rest, *next;
	unsigned int i, own;

	if (zone->lists != 0) {
		own = sctp_zone_list_index();
		element = sctp_zone_list_take(&zone->lists[own], 1);
		if (element != 0) {
			return (element);
		}
		for (i = 1; i < ZONE_LISTS; i++) {
			element = sctp_zone_list_take(&zone->lists[(own + i) % ZONE_LISTS], ZONE_BATCH);
			if (element != 0) {
				/* Keep the others, so that the next calls find them. */
				for (rest = *(void **)element; rest != 0; rest = next) {
					next = *(void **)rest;
					sctp_zone_free(zone, rest);
				}
				return (element);
			}
		}
	}
	return (sctp_userspace_malloc(zone->size));
}

void
sctp_zone_free(struct sctp_zone *zone, void *element)
{
	unsigned int i, own;

	if (element == 0) {
		return;
	}
	if (zone->lists != 0) {
		own = sctp_zone_list_index();
		for (i = 0; i < ZONE_LISTS; i++) {
			if (sctp_zone_list_put(&zone->lists[(own + i) % ZONE_LISTS], element, zone->list_limit)) {
				return;
			}
		}
	}
	sctp_userspace_free(element);
}

/* Must not be called while other threads use the zone. */
void
sctp_zone_destroy(struct sctp_zone *zone)
{
	void *element;
	unsigned int i;

	if (zone->lists == 0) {
		return;
	}
	for (i = 0; i < ZONE_LISTS; i++) {
		while ((element = zone->lists[i].head) != 0) {
			zone->lists[i].head = *(void **)element;
			sctp_userspace_free(element);
		}
		LIST_LOCK_DESTROY(&zone->lists[i]);
	}
	sctp_userspace_free(zone->lists);
	zone->lists = 0;
}
#endif
