/*
 *  chiTCP - A simple, testable TCP stack
 *
 *  An API for managing multiple timers
 */

/*
 *  Copyright (c) 2013-2019, The University of Chicago
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions are met:
 *
 *  - Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 *  - Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 *  - Neither the name of The University of Chicago nor the names of its
 *    contributors may be used to endorse or promote products derived from this
 *    software without specific prior written permission.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 *  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 *  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 *  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 *  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *  POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

#include "chitcp/multitimer.h"
#include "chitcp/log.h"

// helper function that manually cancels the timer and removes it from the linked list, then resets the timer and adds it back to the linked list
// this function is used inside of a locked mutex function so we dont need to lock the mutex here
void reset_timer(single_timer_t *timer, multi_timer_t *mt)
{
    // First, cancel the timer
    chilog(DEBUG, "Resetting timer");

    int should_signal = 0;
    // Remove timer from linked list:
    if (timer->prev == NULL)
    {
        mt->active_timers = timer->next;
    }
    else
    {
        timer->prev->next = timer->next;
    }
    if (timer->next != NULL)
    {
        timer->next->prev = timer->prev;
    }
    // if the callback function is null, fully cancel then return
    if (timer->callback_args == NULL)
    {
        chilog(DEBUG, "CALLBACK FUNC NULL");
        timer->active = false;
        timer->timeout = 0;
        timer->num_timeouts++;
        mt->resetting = false;
        return;
    }
    chilog(DEBUG, "Timer cancelled");
    // Reset the timer
    // place timer in the active-timer linked list in order of soonest to expire based on end_time, using timespec_subtract to compare
    single_timer_t *head = mt->active_timers;
    if (head == NULL)
    {
        mt->active_timers = timer;
    }
    else
    {
        struct timespec *unneeded_result = calloc(1,sizeof(struct timespec));
        while (head->next != NULL && timespec_subtract(unneeded_result, &timer->end_time, &head->end_time) == 0 )
        {
            head = head->next;
        }
        if (head->next == NULL)
        {
            head->next = timer;
            timer->prev = head;
        }
        else
        {
            timer->next = head->next;
            timer->prev = head;
            head->next->prev = timer;
            head->next = timer;
        }
    }
    mt->resetting = false;
    chilog(DEBUG, "Timer reset");
    return;
}


// helper function to directly add the timeout to a starttime struct timespec
void add_nanoseconds(struct timespec *time, uint64_t nanoseconds) {
    uint64_t seconds_to_add = nanoseconds / 1000000000;
    uint64_t remaining_nanoseconds = nanoseconds % 1000000000;

    time->tv_sec += seconds_to_add;

    // Check for potential overflow
    if ((time->tv_nsec + remaining_nanoseconds) >= 1000000000) {
        time->tv_sec++;
        time->tv_nsec = (time->tv_nsec + remaining_nanoseconds) - 1000000000;
    } else {
        time->tv_nsec += remaining_nanoseconds;
    }
}

// create a thread function directed to by our pthread_create call
void *mt_thread_function(void *args)
{
    chilog(DEBUG, "Inside of function: mt_thread");
    multi_timer_t *mt = (multi_timer_t *) args;
    single_timer_t *head = mt->active_timers;
    struct timespec now, diff;

    // check that the linked list is not empty and that the head of the linked list is active 
    pthread_mutex_lock(&mt->mt_mutex);
    // make an attr in mt that says if its active or not, and make that activeness the while loop condition
    while (mt->running == true)
    {
        head = mt->active_timers;
        if (head != NULL)
        {
            chilog(DEBUG, "THREAD FUNC: head is not null");
            // get the current time
            clock_gettime(CLOCK_REALTIME, &now);
            // chilog the endtime and the current time
            chilog(DEBUG, "THREAD FUNC: End time: %lis %lins", head->end_time.tv_sec, head->end_time.tv_nsec);
            chilog(DEBUG, "THREAD FUNC: Current time: %lis %lins", now.tv_sec, now.tv_nsec);

            // if the difference is greater than the timeout of the head of the linked list, call the callback function
            if (timespec_subtract(&diff, &head->end_time, &now) == 1)
            {
                head->callback(mt, head, head->callback_args);
                chilog(DEBUG, "THREAD FUNC: Cancel the timer -- Timeout occured.");
                mt->resetting = true;
                reset_timer(head, mt);
                // while (mt->resetting == true)
                // {
                //     // wait for reset to finish
                // }
            }
            else
            {
                chilog(DEBUG, "THREAD FUNC: Sleep for diff");
                // sleep for the difference between the timeout and the current time
                struct timespec df_time;
                df_time.tv_sec = diff.tv_sec;
                df_time.tv_nsec = diff.tv_nsec;
                // chilog the sleep time
                chilog(DEBUG, "THREAD FUNC: Sleep time: %lis %lins", df_time.tv_sec, df_time.tv_nsec);
                // you might not need this loop if the outer loop is enough. we porbably dont need this loop or the state variable
                int timeout_check = pthread_cond_timedwait(&mt->condvar, &mt->mt_mutex, &head->end_time);
                chilog(DEBUG, "COND_TIMEWAIT: PASS");
                if (timeout_check == ETIMEDOUT)
                {
                    chilog(DEBUG, "THREAD FUNC: Wokeup from timeout, call callback function and cancel it");
                    // callback function
                    head->callback(mt, head, head->callback_args);
                    reset_timer(head, mt);
                    // while (mt->resetting == true)
                    // {
                    //     // wait for reset to finish
                    // }

                } 
                else
                {
                    chilog(DEBUG, "THREAD FUNC: Wokeup from condition call");
                    
                }

            }
        }
        else
        {
            pthread_cond_wait(&mt->condvar, &mt->mt_mutex);
            chilog(DEBUG, "NORMAL COND WAIT: PASS");
        }
    }
    chilog(DEBUG, "THREAD FUNCTION ENDING: Unlocked mutex from thread function");
    pthread_mutex_unlock(&mt->mt_mutex);

    return NULL;
}

/* See multitimer.h */
int timespec_subtract(struct timespec *result, struct timespec *x, struct timespec *y)
{
    struct timespec tmp;
    tmp.tv_sec = y->tv_sec;
    tmp.tv_nsec = y->tv_nsec;

    /* Perform the carry for the later subtraction by updating tmp. */
    if (x->tv_nsec < tmp.tv_nsec) {
        uint64_t sec = (tmp.tv_nsec - x->tv_nsec) / SECOND + 1;
        tmp.tv_nsec -= SECOND * sec;
        tmp.tv_sec += sec;
    }
    if (x->tv_nsec - tmp.tv_nsec > SECOND) {
        uint64_t sec = (x->tv_nsec - tmp.tv_nsec) / SECOND;
        tmp.tv_nsec += SECOND * sec;
        tmp.tv_sec -= sec;
    }

    /* Compute the time remaining to wait.
       tv_nsec is certainly positive. */
    result->tv_sec = x->tv_sec - tmp.tv_sec;
    result->tv_nsec = x->tv_nsec - tmp.tv_nsec;

    /* Return 1 if result is negative. */
    return x->tv_sec < tmp.tv_sec;
}


/* See multitimer.h */
/*
 * mt_init - Initializes the multitimer
 *
 * Creates a new multitimer with one or more timers.
 * The timers will be numbered 0, 1, 2, ..., num_timers-1
 *
 * mt: A pointer to enough memory for a multitimer_t struct
 *
 * num_timers: The number of timers
 *
 * Returns:
 *  - CHITCP_OK: multitimer created successfully
 *  - CHITCP_ENOMEM: Could not allocate memory for multitimer
 *  - CHITCP_EINIT: Could not initialize some part of the multitimer
 *  - CHITCP_ETHREAD: Could not create multitimer thread
 */
int mt_init(multi_timer_t *mt, uint16_t num_timers)
{
    chilog(DEBUG, "Inside of function: mt_init");
    
    //mt = calloc(1, sizeof(multi_timer_t));

    // Check for valid multitimer
    if (mt == NULL)
    {
        return CHITCP_EINIT;
    }

    // Create the multitimer
    mt->num_timers = num_timers;
    mt->timers = NULL;
    mt->active_timers = NULL;
    mt->running = true;
    mt->resetting = false;
    clock_gettime(CLOCK_REALTIME, &mt->start_time);

    // Make an array of single timers
    mt->timers = calloc(1,num_timers * sizeof(single_timer_t));
    if (mt->timers == NULL)
    {
        return CHITCP_ENOMEM;
    }
    for (int i = 0; i < num_timers; i++)
    {
        single_timer_t *new_timer = &mt->timers[i];
        new_timer->id = i;
        new_timer->active = false;
        new_timer->num_timeouts = 0;
        new_timer->prev = NULL;
        new_timer->next = NULL;
        new_timer->callback = NULL;
        new_timer->callback_args = NULL;
    }


    int rc = pthread_mutex_init(&mt->mt_mutex, NULL);
    if (rc != 0)
    {
        return CHITCP_ETHREAD;
    }
    pthread_mutex_lock(&mt->mt_mutex);
    pthread_cond_init(&mt->condvar, NULL);

    // Create the thread for the multitimer and send it to the thread function
    rc = pthread_create(&mt->thread, NULL, mt_thread_function, mt);
    if (rc != 0)
    {
        return CHITCP_ETHREAD;
    }
    pthread_mutex_unlock(&mt->mt_mutex);
    chilog(DEBUG, "Returning from init");

    return CHITCP_OK;
}


/* See multitimer.h */
int mt_free(multi_timer_t *mt)
{
    chilog(DEBUG, "Inside of function: mt_free");
    pthread_mutex_lock(&mt->mt_mutex);

    /* Free the linked list to avoid leaving nodes in memory */
    single_timer_t *head = mt->active_timers;
    while (head != NULL)
    {
        single_timer_t *next = head->next;
        free(head);
        head = next;
    }
    free(mt->timers);

    pthread_cond_signal(&mt->condvar);
    mt->running = false;

    // dont cancel just join
    pthread_mutex_unlock(&mt->mt_mutex);
    pthread_join(mt->thread, NULL);
    pthread_mutex_destroy(&mt->mt_mutex);
    pthread_cond_destroy(&mt->condvar);
   
   // dont actually call free here, because this function acts as the free.

    chilog(DEBUG, "Free was sucessful");
    return CHITCP_OK;
}


/* See multitimer.h */
int mt_get_timer_by_id(multi_timer_t *mt, uint16_t id, single_timer_t **timer)
{
    chilog(DEBUG, "Inside of function: mt_get_timer_by_id");
    pthread_mutex_lock(&mt->mt_mutex);

    // iterate through the timers to find the one with the matching id
    for (int i = 0; i < mt->num_timers; i++)
    {
        if (mt->timers[i].id == id)
        {
            *timer = &mt->timers[i];
            chilog(DEBUG, "Unlocked mutex from get_timer_by_id - FOUND");
            pthread_mutex_unlock(&mt->mt_mutex);
            return CHITCP_OK;
        }
    }
    chilog(DEBUG, "Unlocked mutex from get_timer_by_id - NOT FOUND");
    pthread_mutex_unlock(&mt->mt_mutex);

    // Timer with id not found
    return CHITCP_EINVAL;
}


/* See multitimer.h */
int mt_set_timer(multi_timer_t *mt, uint16_t id, uint64_t timeout, mt_callback_func callback, void* callback_args)
{
    chilog(DEBUG, "Inside of function: mt_set_timer");

    // could maybe wake up thread in this function on the first timer set

    single_timer_t *timer;
    mt_get_timer_by_id(mt, id, &timer);

    pthread_mutex_lock(&mt->mt_mutex);
    if (timer == NULL || timer->active)
    {
        // Timer doesn't exit or timer is already active
        pthread_mutex_unlock(&mt->mt_mutex);
        return CHITCP_EINVAL;
    }

    clock_gettime(CLOCK_REALTIME, &timer->end_time);
    add_nanoseconds(&timer->end_time, timeout);
    timer->timeout = timeout;
    timer->callback = callback;
    timer->callback_args = callback_args;
    timer->active = true;

    // place timer in the active-timer linked list in order of soonest to expire based on end_time, using timespec_subtract to compare

    single_timer_t *head = mt->active_timers;
    if (head == NULL)
    {
        chilog(DEBUG, "Timer is the head of the linked list");
        mt->active_timers = timer;
        timer->prev = NULL;
        timer->next = NULL;
    }
    else
    {
        struct timespec *unneeded_result = calloc(1,sizeof(struct timespec));
        while (head->next != NULL && timespec_subtract(unneeded_result, &timer->end_time, &head->end_time) == 0 )
        {
            chilog(DEBUG, "Cycling through list");
            head = head->next;
        }
        if (head->next == NULL)
        {
            chilog(DEBUG, "Timer is the tail of the linked list (could also be head)");
            head->next = timer;
            timer->prev = head;
        }
        else
        {
            timer->next = head->next;
            timer->prev = head;
            head->next->prev = timer;
            head->next = timer;
        }
    }
    if (mt->active_timers == NULL)
    {
        chilog(DEBUG, "Why still null?");
    }
    else
    {
        chilog(DEBUG, "Not null anymore");
    }
    // wake up the thread
    pthread_cond_signal(&mt->condvar);
    pthread_mutex_unlock(&mt->mt_mutex);

    return CHITCP_OK;
}


/* See multitimer.h */
int mt_cancel_timer(multi_timer_t *mt, uint16_t id)
{
    chilog(DEBUG, "Inside of function: mt_cancel_timer");


    single_timer_t *timer;
    mt_get_timer_by_id(mt, id, &timer);
    // lock after to avoid nested locking issues
    pthread_mutex_lock(&mt->mt_mutex);
    if (timer == NULL || !timer->active)
    {
        chilog(DEBUG, "From cancel_timer: timer does not exist or isn't active");
        pthread_mutex_unlock(&mt->mt_mutex);
        return CHITCP_EINVAL;
    }
    timer->active = false;
    timer->timeout = 0;
    timer->callback = NULL;
    timer->callback_args = NULL;
    int should_signal = 0;
    // Remove timer from linked list:
    chilog(DEBUG, "From cancel_timer: Removing timer from linked list");
    if (timer->prev == NULL)
    {
        chilog(DEBUG, "From cancel_timer: Removing head of linked list");
        mt->active_timers = timer->next;
        // should send a signal because that was the next expiring timer 
        should_signal = 1;
    }
    else
    {
        timer->prev->next = timer->next;
    }
    if (timer->next != NULL)
    {
        chilog(DEBUG, "From cancel_timer: Swapping tail of linked list");
        timer->next->prev = timer->prev;
    }

    // only cond signal if that was the head of the linked list
    if (should_signal)
    {
        chilog(DEBUG, "From cancel_timer: Signaling the thread");
        pthread_cond_signal(&mt->condvar);
    }

    chilog(DEBUG, "From cancel_timer: Unlocked mutex");
    pthread_mutex_unlock(&mt->mt_mutex);
    
    return CHITCP_OK;
}


/* See multitimer.h */
int mt_set_timer_name(multi_timer_t *mt, uint16_t id, const char *name)
{
    chilog(DEBUG, "Inside of function: mt_set_timer_name");
    pthread_mutex_lock(&mt->mt_mutex);

    single_timer_t *timer;
    mt_get_timer_by_id(mt, id, &timer);
    if (timer == NULL)
    {
        pthread_mutex_unlock(&mt->mt_mutex);
        return CHITCP_EINVAL;
    }

    strncpy(timer->name, name, sizeof(timer->name) - 1);
    pthread_mutex_unlock(&mt->mt_mutex);
    return CHITCP_OK;
}


/* mt_chilog_single_timer - Prints a single timer using chilog
 *
 * level: chilog log level
 *
 * timer: Timer
 *
 * Returns: Always returns CHITCP_OK
 */
int mt_chilog_single_timer(loglevel_t level, single_timer_t *timer)
{
    struct timespec now, diff;
    clock_gettime(CLOCK_REALTIME, &now);

    if(timer->active)
    {
        /* Compute the appropriate value for "diff" here; it should contain
         * the time remaining until the timer times out.
         * Note: The timespec_subtract function can come in handy here*/
        diff.tv_sec = 0;
        diff.tv_nsec = 0;
        chilog(level, "%i %s %lis %lins", timer->id, timer->name, diff.tv_sec, diff.tv_nsec);
    }
    else
        chilog(level, "%i %s", timer->id, timer->name);

    return CHITCP_OK;
}


/* See multitimer.h */
int mt_chilog(loglevel_t level, multi_timer_t *mt, bool active_only)
{
    /* Your code here */

    return CHITCP_OK;
}
