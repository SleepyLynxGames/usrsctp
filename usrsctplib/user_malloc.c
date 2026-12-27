/*-
 * SPDX-License-Identifier: BSD-3-Clause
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
#if defined(__SANITIZE_ADDRESS__)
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
#define ZONE_LOCK_INIT(zone)	InitializeCriticalSection(&(zone)->mtx)
#define ZONE_LOCK_DESTROY(zone)	DeleteCriticalSection(&(zone)->mtx)
#define ZONE_LOCK(zone)		EnterCriticalSection(&(zone)->mtx)
#define ZONE_UNLOCK(zone)	LeaveCriticalSection(&(zone)->mtx)
#else
#define ZONE_LOCK_INIT(zone)	(void)pthread_mutex_init(&(zone)->mtx, 0)
#define ZONE_LOCK_DESTROY(zone)	(void)pthread_mutex_destroy(&(zone)->mtx)
#define ZONE_LOCK(zone)		(void)pthread_mutex_lock(&(zone)->mtx)
#define ZONE_UNLOCK(zone)	(void)pthread_mutex_unlock(&(zone)->mtx)
#endif

void
sctp_zone_init(struct sctp_zone *zone, size_t size)
{
	ZONE_LOCK_INIT(zone);
	zone->free_list = 0;
	/* A free element holds the pointer to the next one. */
	zone->size = (size < sizeof(void *)) ? sizeof(void *) : size;
	zone->free_count = 0;
	zone->free_limit = 0;
}

/*
 * Keep up to limit freed elements for reuse. Must be called before the zone
 * is used. Without it, a zone is plain malloc() and free().
 */
void
sctp_zone_set_cache(struct sctp_zone *zone, unsigned int limit)
{
#if defined(SCTP_ZONE_NO_CACHE)
	(void)limit;
	zone->free_limit = 0;
#else
	zone->free_limit = limit;
#endif
}

/* As with malloc(), the content of the element is undefined. */
void *
sctp_zone_get(struct sctp_zone *zone)
{
	void *element = 0;

	if (zone->free_limit > 0) {
		ZONE_LOCK(zone);
		element = zone->free_list;
		if (element != 0) {
			zone->free_list = *(void **)element;
			zone->free_count--;
		}
		ZONE_UNLOCK(zone);
	}
	if (element == 0) {
		element = sctp_userspace_malloc(zone->size);
	}
	return (element);
}

void
sctp_zone_free(struct sctp_zone *zone, void *element)
{
	if (element == 0) {
		return;
	}
	if (zone->free_limit > 0) {
		ZONE_LOCK(zone);
		if (zone->free_count < zone->free_limit) {
			*(void **)element = zone->free_list;
			zone->free_list = element;
			zone->free_count++;
			element = 0;
		}
		ZONE_UNLOCK(zone);
	}
	sctp_userspace_free(element);
}

void
sctp_zone_destroy(struct sctp_zone *zone)
{
	void *element;

	while ((element = zone->free_list) != 0) {
		zone->free_list = *(void **)element;
		sctp_userspace_free(element);
	}
	zone->free_count = 0;
	ZONE_LOCK_DESTROY(zone);
}
#endif
