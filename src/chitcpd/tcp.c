
/*
 *  chiTCP - A simple, testable TCP stack
 *
 *  Implementation of the TCP protocol.
 *
 *  chiTCP follows a state machine approach to implementing TCP.
 *  This means that there is a handler function for each of
 *  the TCP states (CLOSED, LISTEN, SYN_RCVD, etc.). If an
 *  event (e.g., a packet arrives) while the connection is
 *  in a specific state (e.g., ESTABLISHED), then the handler
 *  function for that state is called, along with information
 *  about the event that just happened.
 *
 *  Each handler function has the following prototype:
 *
 *  int f(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event);
 *
 *  si is a pointer to the chiTCP server info. The functions in
 *       this file will not have to access the data in the server info,
 *       but this pointer is needed to call other functions.
 *
 *  entry is a pointer to the socket entry for the connection that
 *          is being handled. The socket entry contains the actual TCP
 *          data (variables, buffers, etc.), which can be extracted
 *          like this:
 *
 *            tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
 *
 *          Other than that, no other fields in "entry" should be read
 *          or modified.
 *
 *  event is the event that has caused the TCP thread to wake up. The
 *          list of possible events corresponds roughly to the ones
 *          specified in http://tools.ietf.org/html/rfc793#section-3.9.
 *          They are:
 *
 *            APPLICATION_CONNECT: Application has called socket_connect()
 *            and a three-way handshake must be initiated.
 *
 *            APPLICATION_SEND: Application has called socket_send() and
 *            there is unsent data in the send buffer.
 *
 *            APPLICATION_RECEIVE: Application has called socket_recv() and
 *            any received-and-acked data in the recv buffer will be
 *            collected by the application (up to the maximum specified
 *            when calling socket_recv).
 *
 *            APPLICATION_CLOSE: Application has called socket_close() and
 *            a connection tear-down should be initiated.
 *
 *            PACKET_ARRIVAL: A packet has arrived through the network and
 *            needs to be processed (RFC 793 calls this "SEGMENT ARRIVES")
 *
 *            TIMEOUT: A timeout (e.g., a retransmission timeout) has
 *            happened.
 *
 */

/*
 *  Copyright (c) 2013-2014, The University of Chicago
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or withsend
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
 *    software withsend specific prior written permission.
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
 *  ARISING IN ANY WAY send OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *  POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include "chitcp/log.h"
#include "chitcp/utils.h"
#include "chitcp/buffer.h"
#include "chitcp/chitcpd.h"
#include "serverinfo.h"
#include "connection.h"
#include "tcp.h"
#include <stdlib.h>
#include <string.h>

// Constants for managing the two timers in assignment 2B.
int NUM_TIMERS = 2;
int RTS_TIMER = 0;
int PROBE_TIMER = 1;

// make args struct to pass to timeout function
struct callback_args
{
    serverinfo_t *si;
    chisocketentry_t *entry;
    tcp_timer_type_t type;
};

// default callback function that will be used both for probe and retransmission timeouts
void default_callback(multi_timer_t *mt, single_timer_t *timer, void *args)
{
    struct callback_args *cargs = (struct callback_args *) args;
    chitcpd_timeout(cargs->si, cargs->entry, cargs->type);
}

// function that initializes the retransmission queue
retransmission_queue_t *rts_init()
{
    chilog(DEBUG, "Initializing RTS queue");
    retransmission_queue_t *rts_queue = calloc(1,sizeof(retransmission_queue_t));
    rts_queue->packet = NULL;
    rts_queue->next = NULL;
    rts_queue->prev = NULL;
    rts_queue->was_resent = false;
    return rts_queue;
}
// helper function that adds a packet to the retransmission queue
void rts_add(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event, tcp_packet_t *packet)
{
    chilog(DEBUG, "Adding send packet to RTS queue");
    tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;

    // Allocate memory for the new node
    retransmission_queue_t *new_node = calloc(1, sizeof(retransmission_queue_t));
    // if (new_node == NULL) {
    //     // Error handling for memory allocation failure
    //     chilog(ERROR, "Memory allocation failed for new node");
    //     return;
    // }

    // Initialize the new node
    new_node->packet = packet;
    new_node->next = NULL;
    new_node->prev = NULL;
    new_node->was_resent = false;

    // If the queue is empty, make the new node the head of the queue
    if (tcp_data->rts_queue->packet == NULL) {
        tcp_data->rts_queue = new_node;
        chilog(DEBUG, "Empty RTS queue!");
    } else {
        chilog(DEBUG, "Non-empty RTS queue");
        // print the packet's seq number and the ack number

        // Traverse the queue to find the last node
        retransmission_queue_t *current = tcp_data->rts_queue;
        while (current->next != NULL) {
            current = current->next;
        }

        // Add the new node to the end of the queue
        current->next = new_node;
        new_node->prev = current;
    }

    // If timer is not set yet, we set the timer. If it is already set, mt_set_timer will simply return an error and not set the timer again.
    chilog(DEBUG, "Setting RTS timer");
    struct callback_args *args = (struct callback_args *) calloc(1,sizeof(struct callback_args));
    args->si = si;
    args->entry = entry;
    args->type = RETRANSMISSION;
    mt_set_timer(entry->socket_state.active.tcp_data.multitimer, RTS_TIMER, entry->socket_state.active.tcp_data.RTO, default_callback, args);
}

// function that sets retranssmision variables
void recalculate_rts_vars(chisocketentry_t *entry, tcp_packet_t *packet, uint64_t newest_RTT)
{
    chilog(DEBUG, "Recalculating RTS variables");
    tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
    uint64_t G = 50 * MILLISECOND; // granularity
    uint64_t K = 4;
    uint64_t alpha = 0.125;
    uint64_t beta = 0.250;
    uint64_t min_RTO = 200 * MILLISECOND;

    if (tcp_data->first_rts)
    {
        // when the first RTT measurement R is made
        tcp_data->SRTT = newest_RTT;
        tcp_data->RTTVAR = newest_RTT / 2;
        tcp_data->first_rts = 0;
    } else {
        // subsequent RTT measurement
        tcp_data->RTTVAR = (1 - beta) * tcp_data->RTTVAR + (beta * abs((tcp_data->SRTT - newest_RTT)));
        tcp_data->SRTT = (1 - alpha) * tcp_data->SRTT + (alpha * newest_RTT);
    }

    // RTO equation same whether first or subsequent RTT:
    if (G > K * tcp_data->RTTVAR)
    {
        tcp_data->RTO = tcp_data->SRTT + G;
    } else {
        tcp_data->RTO = tcp_data->SRTT + (K * tcp_data->RTTVAR);
    }

    if (tcp_data->RTO < min_RTO)
    {
        tcp_data->RTO = min_RTO;
    }
}

// helper function that removes packets from RTS queue based on whether they were
// acknowledged, then stops the timer if the RTS queue is empty and resets it otherwise
void rts_remove(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event, tcp_packet_t *packet)
{   
    chilog(DEBUG, "Removing packet from RTS queue");
    tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
    retransmission_queue_t *rts_queue = tcp_data->rts_queue;
  
    // check if the RTS_QUEUE is empty
    if (rts_queue->packet == NULL)
    {
        chilog(DEBUG, "RTS queue is empty, no packets to remove");
        return;
    }

    chilog(DEBUG, "Removing rcvd packet from non-empty RTS queue");
    retransmission_queue_t *current = rts_queue;

    uint64_t newest_RTT;
    struct timespec current_time;
    struct timespec *newest_RTT_ts = malloc(sizeof(struct timespec));

    uint32_t ack_value = SEG_ACK(packet);
    chilog(DEBUG, "ACK value: %d", ack_value);

    while (current != NULL)
    {
        chilog(DEBUG, "Packet time");
        chilog(DEBUG, "Packet value: %d", SEG_SEQ(current->packet) + SEG_LEN(current->packet));
        if (ack_value >= SEG_SEQ(current->packet) + SEG_LEN(current->packet)) // Check that this line does not fail. Could be source of error. Might need to be +1 of this.
        {
            chilog(DEBUG, "A packet was acknowledged and will be removed from RTS queue");
            // Remove node from queue
            if (current->prev != NULL)
            {
                current->prev->next = current->next;
                chilog(DEBUG, "Prev node is not NULL");
            }
            if (current->next != NULL)
            {
                current->next->prev = current->prev;
                chilog(DEBUG, "Next node is not NULL");
            }
            if (current == rts_queue)
            {
                // if the node is the head of the queue, update the head while checking if the next node is NULL
                if (current->next != NULL)
                {
                    chilog(DEBUG, "RTS queue fails to be empty after removal");
                    rts_queue = current->next;
                    rts_queue->prev = NULL;
                } else {
                    chilog(DEBUG, "RTS queue is now empty after removal");
                    tcp_data->rts_queue = rts_init();
                    // check if the RTS_QUEUE is empty
                    if (tcp_data->rts_queue->packet == NULL)
                    {
                        chilog(DEBUG, "141 RTS queue is empty, no packets to remove");
                    }
                    else
                    {
                        chilog(DEBUG, "414 RTS queue is not empty, packets remain");
                        chilog(DEBUG, "remaining rts_queue packet: %d", SEG_SEQ(tcp_data->rts_queue->packet) + SEG_LEN(tcp_data->rts_queue->packet));
                    }
                }
            }

            // Recalculate RTO variables only if packet was not resent
            if (!(current->was_resent)) {
                chilog(DEBUG, "Packet was not resent so we can recalculate RTS variables");
                clock_gettime(CLOCK_MONOTONIC, &current_time);
                timespec_subtract(newest_RTT_ts, &current_time, &current->sent_time);
                // convert timespec to milliseconds
                newest_RTT = newest_RTT_ts->tv_sec * 1000 + newest_RTT_ts->tv_nsec / 1000000;
                recalculate_rts_vars(entry, current->packet, newest_RTT);
            }
            chilog(DEBUG, "Freeing RTS queue packet");
            free(current->packet);
            free(current);
            chilog(DEBUG, "RTS queue packet freed");
            //break;
        }
        else {
            chilog(DEBUG, "Packet was not acknowledged");
            // chilog the packet's seq number and the ack number
            chilog(DEBUG, "-Packet seq number and seq + len: %d, %d", SEG_SEQ(current->packet), SEG_SEQ(current->packet) + SEG_LEN(current->packet));
            chilog(DEBUG, "ack value: %d", ack_value);
        }

        current = current->next;
    }
    chilog(DEBUG, "RTS queue passed through");

    // Cancel timer, then reset timer if packets remain in the queue.
    mt_cancel_timer(tcp_data->multitimer, RTS_TIMER);
    if (tcp_data->rts_queue->packet != NULL)
    {
        chilog(DEBUG, "RTS queue still contains packets, resetting RTS timer");
        struct callback_args *args = (struct callback_args *) calloc(1,sizeof(struct callback_args));
        args->si = si;
        args->entry = entry;
        args->type = RETRANSMISSION;
        mt_set_timer(tcp_data->multitimer,RTS_TIMER,tcp_data->RTO, default_callback, args);
    }
    free(newest_RTT_ts);
}

void tcp_data_init(serverinfo_t *si, chisocketentry_t *entry)
{
    tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;

    tcp_data->pending_packets = NULL;
    pthread_mutex_init(&tcp_data->lock_pending_packets, NULL);
    pthread_cond_init(&tcp_data->cv_pending_packets, NULL);

    /* Initialization of additional tcp_data_t fields,
     * and creation of retransmission thread, goes here */
    multi_timer_t *mt_mem = calloc(1, sizeof(multi_timer_t));
    tcp_data->multitimer = mt_mem;
    mt_init(tcp_data->multitimer,NUM_TIMERS);

    // calloc the retransmission queue
    tcp_data->rts_queue = rts_init();
    tcp_data->RTO = 200 * MILLISECOND;
    tcp_data->first_rts = 1;

    // calloc the persist_packet_to_resend
    tcp_data->persist_packet_to_resend = calloc(1,sizeof(tcp_packet_t));
    tcp_data->has_previously_expired = false;
}

void tcp_data_free(serverinfo_t *si, chisocketentry_t *entry)
{
    chilog(DEBUG, "Freeing TCP data!");
    tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;

    circular_buffer_free(&tcp_data->send);
    circular_buffer_free(&tcp_data->recv);
    chitcp_packet_list_destroy(&tcp_data->pending_packets);
    pthread_mutex_destroy(&tcp_data->lock_pending_packets);
    pthread_cond_destroy(&tcp_data->cv_pending_packets);

    /* Cleanup of additional tcp_data_t fields goes here */
    //mt_free(tcp_data->multitimer);
}

// Call this function in case of TIMEOUT_RTX event.
// This function will modify RTO appropriately, retransmit the earliest segment
// that has not been acknowledged by the TCP receiver, and restart the RTS timer.
int chitcpd_rts_timeout_event_helper(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    chilog(DEBUG, "RTS TIMEOUT event helper function");
    tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
    tcp_data->RTO *= 2;
    // Go-back-N: resend all packets
    chilog(DEBUG, "Resending all packets from RTS queue");
    retransmission_queue_t *current = tcp_data->rts_queue;
    while (current != NULL)
    {
        chilog(DEBUG, "Resending a single packet from RTS queue");
        chitcpd_send_tcp_packet(si, entry, current->packet);
        chilog(DEBUG, "packet was sent");
        current->was_resent = true;
        current = current->next;
    }
    chilog(DEBUG, "All packets from RTS queue resent");

    // make args struct to pass to timeout function
    struct callback_args *args = (struct callback_args *) calloc(1,sizeof(struct callback_args));
    args->si = si;
    args->entry = entry;
    args->type = RETRANSMISSION;
    mt_set_timer(tcp_data->multitimer,RTS_TIMER,tcp_data->RTO, default_callback, args);
    chilog(DEBUG, "RTS timeout resent all returning");
    return CHITCP_OK;
}

int chitcpd_pst_timeout_event_helper(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    chilog(DEBUG, "PERSIST TIMEOUT event helper function");
    tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;

    // check if send buffer is empty. if it is, reset the timer and return. otherwise, send a probe packet
    if (circular_buffer_count(&tcp_data->send) == 0)
    {
        struct callback_args *args = (struct callback_args *) calloc(1,sizeof(struct callback_args));
        args->si = si;
        args->entry = entry;
        args->type = PERSIST;
        mt_set_timer(tcp_data->multitimer,PROBE_TIMER,200 * MILLISECOND, default_callback, args);
        return CHITCP_OK;
    } else {
        // Construct probe packet with a single byte of data from the send buffer
        // if has_previously_expired is true, resend the packet that was previously sent
        // otherwise, send a new packet and set has_previously_expired to true and store the packet in persist_packet_to_resend
        tcp_packet_t *probe_packet = calloc(1, sizeof(tcp_packet_t));
        chitcpd_tcp_packet_create(entry, probe_packet, NULL, 0);
        tcphdr_t *probe_header = TCP_PACKET_HEADER(probe_packet);
        probe_header->seq = chitcp_htonl(tcp_data->SND_NXT);
        probe_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
        probe_header->win = chitcp_htons(tcp_data->RCV_WND);
        probe_header->ack = 1;

        if (tcp_data->has_previously_expired)
        {
            chitcpd_send_tcp_packet(si, entry, tcp_data->persist_packet_to_resend);
        } else {
            chitcpd_send_tcp_packet(si, entry, probe_packet);
            tcp_data->has_previously_expired = true;
            tcp_data->persist_packet_to_resend = probe_packet;
        }

        // Set the persist timer
        struct callback_args *args = (struct callback_args *) calloc(1,sizeof(struct callback_args));
        args->si = si;
        args->entry = entry;
        args->type = PERSIST;
        mt_set_timer(tcp_data->multitimer,PROBE_TIMER,200 * MILLISECOND, default_callback, args);
        return CHITCP_OK;
    }
}


/*
Call this function in case of packet arrival event. This function condenses general
handling of packets for all states by checking universally binding conditionals 
identified in RFC 793 before doing checks for individual states.

When using this helper function, always check if its -1 
*/
int chitcpd_packet_handler_helper(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    chilog(DEBUG, "PACKET HANDLER: Packet handler helper function");
    // Gather general packet information for later user
    tcp_packet_t *rcvd_packet = NULL;
    tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
    tcp_state_t tcp_state = entry->tcp_state;
    // Acceptable boolean starts True, and is turned False when we must send an Ack / reset segment.
    int acceptable = 1;

    pthread_mutex_lock(&(tcp_data->lock_pending_packets));
    if (tcp_data->pending_packets) 
    {
        /* tcp_data->pending_packets points to the head node of the list */
        rcvd_packet = tcp_data->pending_packets->packet;

        /* This removes the list node at the head of the list */
        chitcp_packet_list_pop_head(&tcp_data->pending_packets);
    }
    else
    {
        chilog(DEBUG, "No packet recieved in buffer");
        return CHITCP_OK;
    }
    pthread_mutex_unlock(&(tcp_data->lock_pending_packets));


    tcphdr_t *header = TCP_PACKET_HEADER(rcvd_packet);

    if (header->rst == 1)
    {
        chilog(DEBUG, "Recevied a reset packet, dropping it here to avoid Inf loop, fix later");
        return CHITCP_OK;
    }

    // Universal packet handling conditions, as specified from TCP page 69 onwards :
    // (def check number conversions here)
    if ((tcp_state != CLOSED) && (tcp_state != LISTEN) && (tcp_state != SYN_SENT))
    {
        if (tcp_data->RCV_WND == 0)
        {
            chilog(DEBUG, "PACKET HANDLING: wndlen == 0");
            chilog(DEBUG, "PACKET HANDLING: RCV_WND = %d", tcp_data->RCV_WND);
            if (SEG_LEN(rcvd_packet) == 0)
            {
                if (SEG_SEQ(rcvd_packet) != tcp_data->RCV_NXT)
                {
                    acceptable = 0;
                    chilog(DEBUG, "PACKET HANDLING: wndlen == 0, seglen == 0, not acceptable");
                }
            }
            else
            {
                // wnd = 0, seg > 0, not acceptable
                acceptable = 0;
                chilog(DEBUG, "PACKET HANDLING: wndlen == 0, seglen > 0, not acceptable");
            }

        }
        else if (tcp_data->RCV_WND > 0)
        {
            chilog(DEBUG, "PACKET HANDLING: wndlen > 0");
            if (SEG_LEN(rcvd_packet) == 0)
            {
                if ((tcp_data->RCV_NXT > SEG_SEQ(rcvd_packet)) || (SEG_SEQ(rcvd_packet) >= (tcp_data->RCV_NXT + tcp_data->RCV_WND)))
                {
                    acceptable = 0;
                    chilog(DEBUG, "PACKET HANDLING: wndlen == 0, seglen > 0, not acceptable");
                }
            }
            else
            {
                if (((tcp_data->RCV_NXT > (SEG_SEQ(rcvd_packet) + SEG_LEN(rcvd_packet) - 1)) || ((SEG_SEQ(rcvd_packet) + SEG_LEN(rcvd_packet) - 1) >= (tcp_data->RCV_NXT + tcp_data->RCV_WND))) && 
                ((tcp_data->RCV_NXT > SEG_SEQ(rcvd_packet)) || (SEG_SEQ(rcvd_packet) >= (tcp_data->RCV_NXT + tcp_data->RCV_WND))))
                {
                    chilog(DEBUG, "PACKET HANDLING: wndlen > 0, seglen > 0, not acceptable");
                    acceptable = 0;
                }
            }
        }
        // if syn and acceptable, do much more
        if (header->syn == 1 && acceptable) // CHECK THE &&ACCEPTABLE HERE
        {
            // FIX LATER: if syn (which should == ISS) is "in the window," set acceptable to 0 and do much more
            if (tcp_data->SND_NXT <= tcp_data->ISS < tcp_data->SND_NXT+tcp_data->SND_WND)
            {
                chilog(DEBUG, "SYN found in window");

                // Step #1: All outstanding RECEIVES and SENDS are met with reset segments
                circular_buffer_close(&tcp_data->send);

                // Step #2: Flush the segment queue completely empty
                pthread_mutex_lock(&(tcp_data->lock_pending_packets));
                if (tcp_data->pending_packets) 
                {
                    // flush pending packet list
                    chitcp_packet_list_destroy(&tcp_data->pending_packets);
                }
                pthread_mutex_unlock(&(tcp_data->lock_pending_packets));

                // Step #3: Give the user a general "connection reset" signal 
                // (this is just a copy of unacceptable that allows freeing afterwards)
                tcp_packet_t *rst_packet = calloc(1, sizeof(tcp_packet_t));
                tcphdr_t *rst_header;
                chitcpd_tcp_packet_create(entry, rst_packet, NULL, 0);
                rst_header = TCP_PACKET_HEADER(rst_packet);

                // should do conversion here?
                rst_header->rst = 1;
                rst_header->seq = chitcp_htonl(tcp_data->SND_NXT); 
                rst_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT); 
                rst_header->ack = 1; // setting the SYN flag to 1

                chilog(DEBUG, "PACKET HANDLING: Removing received packet from RTS queue, then adding send packet.");
                rts_remove(si, entry, event, rcvd_packet);
                chitcpd_send_tcp_packet(si, entry, rst_packet);
                rts_add(si, entry, event, rst_packet);

                // Step #4: Update to CLOSED state
                chitcpd_update_tcp_state(si, entry, CLOSED);
                // Step #5: Delete the Transmission Control Block
                circular_buffer_free(&tcp_data->send);
                circular_buffer_free(&tcp_data->recv);
                // etc...
                
            }
        }
        if (header->ack == 0)
        {
            acceptable = 0;
            chilog(DEBUG, "PACKET HANDLING: ack == 0 not acceptable");
        }
    }

    // Individualistic handling based on state :
    chilog(DEBUG, "PACKET HANDLING: checking if acceptable");
    if (acceptable)
    {
        chilog(DEBUG, "PACKET HANDLING: Acceptable packet");
        // if a zero window is received, we set the persist timer
        if (SEG_WND(rcvd_packet) == 0)
        {
            struct callback_args *args = (struct callback_args *) calloc(1,sizeof(struct callback_args));
            args->si = si;
            args->entry = entry;
            args->type = PERSIST;
            mt_set_timer(tcp_data->multitimer,PROBE_TIMER,tcp_data->RTO, default_callback, args);
        } else {
            mt_cancel_timer(tcp_data->multitimer, PROBE_TIMER);
            tcp_data->has_previously_expired = false;
        }
        


        // when something goes wrong in one of these states, set acceptable to 1 and break.
        if (tcp_state == LISTEN)
        {
            if (header->ack==1)
            {
                // NOTE: Make Ed post about this conditional, as it seems contradictory.
                acceptable = 0;
            }
            else if (header->syn == 1)
            {
                /* Initialize tcp_data */
                
                // Eventually will randomize starting values for ISS, UNA, NXT, where UNA 
                // for sending
                tcp_data->ISS = 1044;
                tcp_data->SND_UNA = tcp_data->ISS; // The earliest unacknowledged sequence number. Must equal ISS here.
                tcp_data->SND_NXT = tcp_data->ISS + 1; // The next sequence number that can be used to send data.
                tcp_data->SND_WND = SEG_WND(rcvd_packet); // LB = SND_UNA, RB = (Size window -- SND_UNA) AKA size of buffer for other host
                
                // for receiving
                tcp_data->IRS = SEG_SEQ(rcvd_packet);
                tcp_data->RCV_NXT = SEG_SEQ(rcvd_packet) + 1;
                tcp_data->RCV_WND = TCP_BUFFER_SIZE;
                
                /* Construct ACK and SYN packet */
                tcp_packet_t *send_packet = calloc(1, sizeof(tcp_packet_t));
                chitcpd_tcp_packet_create(entry, send_packet, NULL, 0);
                
                // Get pointer to header
                tcphdr_t *send_header = TCP_PACKET_HEADER(send_packet);
                
                // Fill in header fields based on received packet
                send_header->seq = chitcp_htonl(tcp_data->ISS); 
                send_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
                send_header->win = chitcp_htons(tcp_data->RCV_WND);
                
                // flags
                send_header->ack = 1;
                send_header->syn = 1;

                // Send the send_packet off to the peer socket
                chilog(DEBUG, "PACKET HANDLING: Removing received packet from RTS queue, then adding send packet.");
                rts_remove(si, entry, event, rcvd_packet);
                chitcpd_send_tcp_packet(si, entry, send_packet);
                rts_add(si, entry, event, send_packet);

                // Update the state of the connection to SYN_RCVD
                chitcpd_update_tcp_state(si, entry, SYN_RCVD);
            }
            else
            {
                acceptable = 0;
            }
        }
        else if (tcp_state == SYN_RCVD)
        {
            if (header->ack == 1)
            {

                // Update the fields
                // for sending


                tcp_data->SND_WND = SEG_WND(rcvd_packet);

                // for receiving
                tcp_data->RCV_NXT = SEG_SEQ(rcvd_packet);   

                // Only action needed is to change state of connection.
                chitcpd_update_tcp_state(si, entry, ESTABLISHED);

                tcp_data->SND_UNA = SEG_ACK(rcvd_packet);

                rts_remove(si, entry, event, rcvd_packet);
            } 
            else 
            {
                acceptable = 0;
            }
        }
        else if (tcp_state == SYN_SENT)
        {
            // Note: read manual again and see if ack necessarily needs to be set for this part?
            if ((header->ack == 1) && (header->syn == 1))
            {
                if ((SEG_ACK(rcvd_packet) <= tcp_data->ISS) || (SEG_ACK(rcvd_packet) > tcp_data->SND_NXT) || (tcp_data->SND_UNA > SEG_ACK(rcvd_packet)))
                {
                    acceptable = 0;
                }
                else
                {
                    /* Set tcp_data from peer */
                    // for sending
                    tcp_data->SND_UNA = SEG_ACK(rcvd_packet);
                    tcp_data->SND_WND = SEG_WND(rcvd_packet);

                    // for receiving
                    tcp_data->IRS = SEG_SEQ(rcvd_packet);
                    tcp_data->RCV_NXT = tcp_data->IRS + 1;

                    // Construct ACK packet to send together
                    tcp_packet_t *send_packet = calloc(1, sizeof(tcp_packet_t));
                    chitcpd_tcp_packet_create(entry, send_packet, NULL, 0);
                    /* Get pointer to header */
                    tcphdr_t *send_header = TCP_PACKET_HEADER(send_packet);
                    /* Fill in header fields based on received packet */
                    send_header->seq = chitcp_htonl(tcp_data->SND_UNA);
                    send_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
                    send_header->win = chitcp_htons(tcp_data->RCV_WND);

                    // flags
                    send_header->ack = 1;


                    // Send the send_packet off to the peer socket
                    chilog(DEBUG, "PACKET HANDLING: Removing received packet from RTS queue, then adding send packet.");
                    rts_remove(si, entry, event, rcvd_packet);
                    chitcpd_send_tcp_packet(si, entry, send_packet);
                    rts_add(si, entry, event, send_packet);     // might want to comment this one out
                    // Update the state of the connection to ESTABLISHED
                    chitcpd_update_tcp_state(si, entry, ESTABLISHED);
                }
            }
            else
            {
                acceptable = 0;
                // Note: if you must account for separate syn and ack, then this may fail
            }
        }
        else if (tcp_state == ESTABLISHED) 
        {

            // We received a packet in the ESTABLISHED state.
            // We will be sending an ACK packet back to the sender.

            // We begin by checking the sequence number of the received packet.
            // If the sequence number is not what we expect, we will drop the packet.
            // If the sequence number is what we expect, we will process the packet and send an ACK.

            // Check if the sequence number is what we expect
            if (SEG_SEQ(rcvd_packet) != tcp_data->RCV_NXT)
            {
                // A note: This approach practically does the following:
                // After getting a packet out of order, it will be added to the end of the same queue we dequeued it from.
                // This approach is not the best in terms of performance, but it is the simplest to implement.
                chilog(DEBUG, "Received packet with unexpected sequence number. Adding it to pending packets.");

                // Note: for now we will add these in no particular order to the list. Later that will be changed
                pthread_mutex_lock(&(tcp_data->lock_pending_packets));
                chitcp_packet_list_append(&tcp_data->pending_packets, rcvd_packet);
                pthread_mutex_unlock(&(tcp_data->lock_pending_packets));

                // For debugging purposes, print the contents of the pending packets list. Print the size of the list.
                chilog(DEBUG, "Size of pending packets list: %d", chitcp_packet_list_size(tcp_data->pending_packets));

                return CHITCP_OK;
            }
            
            // for sending
            tcp_data->SND_UNA = SEG_ACK(rcvd_packet);
            tcp_data->SND_WND = SEG_WND(rcvd_packet);

            // for receiving
            tcp_data->RCV_NXT = SEG_SEQ(rcvd_packet) + SEG_LEN(rcvd_packet);
            tcp_data->RCV_WND = circular_buffer_capacity(&tcp_data->recv) - circular_buffer_count(&tcp_data->recv);

            // Conditions to determine whether we need to send a ACK packet back.
            tcphdr_t * rcvd_header = TCP_PACKET_HEADER(rcvd_packet);
            if(rcvd_header->fin == 1)
            {
                chilog(DEBUG, "Received a FIN packet");
                // Update the state of the connection to CLOSE_WAIT
                chitcpd_update_tcp_state(si, entry, CLOSE_WAIT);
            }else if (SEG_LEN(rcvd_packet) == 0)
            {
                chilog(DEBUG, "Received a packet with no payload. Dropping it.");
                return CHITCP_OK;
            }else
            {
                // Put incoming data into receive buffer
                circular_buffer_write(&tcp_data->recv, TCP_PAYLOAD_START(rcvd_packet), SEG_LEN(rcvd_packet), true);
            }

            // Construct ACK packet to send together
            tcp_packet_t *send_packet = calloc(1, sizeof(tcp_packet_t));
            chitcpd_tcp_packet_create(entry, send_packet, NULL, 0);
            /* Get pointer to header */
            tcphdr_t *send_header = TCP_PACKET_HEADER(send_packet);
            /* Fill in header fields based on received packet */
            send_header->seq = chitcp_htonl(tcp_data->SND_UNA);
            send_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
            send_header->win = chitcp_htons(tcp_data->RCV_WND);

            // flags
            send_header->ack = 1;
           
            // Send the send_packet off to the peer socket
            chilog(DEBUG, "PACKET HANDLING: Removing received packet from RTS queue, then adding send packet.");
            rts_remove(si, entry, event, rcvd_packet);
            chitcpd_send_tcp_packet(si, entry, send_packet); // TODO: Uncomment this later. Commented for testing half_duplex transmissions
            rts_add(si, entry, event, send_packet);
        }
        else if (tcp_state == FIN_WAIT_1)
        {
            // If we enter here we are guaranteed that we have received an ACK

            // Do same thing as in established state processing, plus
            // if our FIN is now acknowledged then enter FIN-WAIT-2 and continue processing in that state.
            
            // We need to check whether we have received a FIN packet
            tcphdr_t * rcvd_header = TCP_PACKET_HEADER(rcvd_packet);

            if(rcvd_header->fin == 1)
            {
                // We will be moving to CLOSING state and sending an ACK
                chilog(DEBUG, "Received a FIN packet");

                // Updating tcp_data values
                tcp_data->RCV_NXT = tcp_data->RCV_NXT + 1;
                tcp_data->SND_UNA = SEG_ACK(rcvd_packet) + 1; // We need to add 1 to the ACK number 

                // Construct ACK packet to send together
                tcp_packet_t *send_packet = calloc(1, sizeof(tcp_packet_t));

                chitcpd_tcp_packet_create(entry, send_packet, NULL, 0);
                /* Get pointer to header */
                tcphdr_t *send_header = TCP_PACKET_HEADER(send_packet);
                /* Fill in header fields based on received packet */
                send_header->seq = chitcp_htonl(tcp_data->SND_UNA);
                send_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
                send_header->win = chitcp_htons(tcp_data->RCV_WND);

                // flags
                send_header->ack = 1;

                // Send the send_packet off to the peer socket
                chilog(DEBUG, "PACKET HANDLING: Removing received packet from RTS queue, then adding send packet.");
                rts_remove(si, entry, event, rcvd_packet);
                chitcpd_send_tcp_packet(si, entry, send_packet);
                rts_add(si, entry, event, send_packet);

                // Update the state of the connection to CLOSING
                chitcpd_update_tcp_state(si, entry, CLOSING);
            }else{
                // If we have not received a FIN packet, we will just update the state to FIN_WAIT_2
                chitcpd_update_tcp_state(si, entry, FIN_WAIT_2);
            }
        }
        else if (tcp_state == FIN_WAIT_2)
        {
            /* Awaits implementation */

            // Do same thing as in established state processing, plus if the retransmission queue is empty, 
            // the user's CLOSE can be acknowledged ("ok") but do not delete the TCB.

            // checking flags on the received packet
            tcphdr_t * rcvd_header = TCP_PACKET_HEADER(rcvd_packet);
            if(rcvd_header->fin == 1)
            {
                chilog(DEBUG, "Received a FIN packet");

                // Updating tcp_data values
                tcp_data->RCV_NXT = tcp_data->RCV_NXT + 1;
                tcp_data->SND_UNA = SEG_ACK(rcvd_packet);

                // Construct ACK packet to send together
                tcp_packet_t *send_packet = calloc(1, sizeof(tcp_packet_t));

                chitcpd_tcp_packet_create(entry, send_packet, NULL, 0);
                /* Get pointer to header */
                tcphdr_t *send_header = TCP_PACKET_HEADER(send_packet);
                /* Fill in header fields based on received packet */
                send_header->seq = chitcp_htonl(tcp_data->SND_UNA);
                send_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
                send_header->win = chitcp_htons(tcp_data->RCV_WND);

                // flags
                send_header->ack = 1;

                // Send the send_packet off to the peer socket
                chilog(DEBUG, "PACKET HANDLING: Removing received packet from RTS queue, then adding send packet.");
                rts_remove(si, entry, event, rcvd_packet);
                chitcpd_send_tcp_packet(si, entry, send_packet);
                rts_add(si, entry, event, send_packet);

                // Update the state of the connection to TIME_WAIT
                chitcpd_update_tcp_state(si, entry, TIME_WAIT);


                // TODO: Ask on Ed how do we handle the timeout to change the state to CLOSED

                // In some time we will update this state to CLOSED
                chitcpd_update_tcp_state(si, entry, CLOSED);
            }
        }
        else if (tcp_state == CLOSE_WAIT)
        {   

        }
        else if (tcp_state == CLOSING)
        {
            // Do same thing as in established state processing, plus if the ACK acknowledges 
            // our FIN then enter the TIME-WAIT state, otherwise ignore the segment.

            // If we are here then we have received an ACK
            // Simply set the state to TIME_WAIT
            rts_remove(si, entry, event, rcvd_packet);

            chitcpd_update_tcp_state(si, entry, TIME_WAIT);

            // TODO: Ask on Ed how do we handle the timeout to change the state to CLOSED

            // In some time we will update this state to CLOSED
            chitcpd_update_tcp_state(si, entry, CLOSED);
        }
        else if (tcp_state == LAST_ACK)
        {
            /* Awaits implementation */

            // The only thing that can arrive in this state is an acknowledgment of our FIN.  
            // If our FIN is now acknowledged, delete the TCB, enter the CLOSED state, and return.

            rts_remove(si, entry, event, rcvd_packet);
            
            chitcpd_update_tcp_state(si, entry, CLOSED);
        }
    } else {
        chilog(DEBUG, "PACKET HANDLING: Packet not acceptable");
    }

    // if (!acceptable)
    // {
    //     // This would be how we send a reset packet, although this is unnecessary for chiTCP.
    //     // Will keep this here to use "acceptable" as a general catcher of correct implementation 
    //     // in packet handling.
    //     tcp_packet_t *rst_packet = calloc(1, sizeof(tcp_packet_t));
    //     tcphdr_t *rst_header;
    //     chitcpd_tcp_packet_create(entry, rst_packet, NULL, 0);
    //     rst_header = TCP_PACKET_HEADER(rst_packet);

    //     // should do conversion here?
    //     rst_header->rst = 1;
    //     rst_header->seq = chitcp_htonl(tcp_data->SND_NXT); 
    //     rst_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT); 
    //     rst_header->ack = 1; // setting the SYN flag to 1

    //     chitcpd_send_tcp_packet(si, entry, rst_packet);
    // }
    
    chitcp_tcp_packet_free(rcvd_packet);
    return CHITCP_OK;
}


int chitcpd_tcp_state_handle_CLOSED(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == APPLICATION_CONNECT)
    {
        // Creating TCB and sending SYN packet to the recepient.
        tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
        /* Initialize tcp_data */
        // Eventually will randomize starting values for ISS, UNA, NXT, where UNA 
        tcp_data->ISS = 468;
        tcp_data->SND_UNA = tcp_data->ISS; // The earliest unacknowledged sequence number.
        tcp_data->SND_NXT = tcp_data->ISS + 1; // The next sequence number that can be used to send data. Set to UNA+1 at start.
        tcp_data->SND_WND = TCP_BUFFER_SIZE; // LB = SND_UNA, RB = (Size window -- SND_UNA) AKA size of buffer for other host
        
        // miscelanous values - they will be set to some meaningful later on
        tcp_data->IRS = 1;
        tcp_data->RCV_NXT = 1;
        tcp_data->RCV_WND = TCP_BUFFER_SIZE;
        
        // Constructing a SYN packet
        /* Allocate memory for the packet */
        tcp_packet_t *packet = calloc(1, sizeof(tcp_packet_t));

        /* Used to easily access header fields */
        tcphdr_t *header;

        chitcpd_tcp_packet_create(entry, packet, NULL, 0);

        /* Get pointer to header */
        header = TCP_PACKET_HEADER(packet);

        /* Fill in header fields */
        header->seq = chitcp_htonl(tcp_data->ISS); 
        header->win = chitcp_htons(tcp_data->RCV_WND);
        header->syn = 1; // setting the SYN flag to 1

        // Send SYN packet (1st packet in 3-way handshake)
        chitcpd_send_tcp_packet(si, entry, packet);
        rts_add(si, entry, event, packet);
        // Update the state of the connection to SYN_SENT
        chitcpd_update_tcp_state(si, entry, SYN_SENT);
    }
    else if (event == CLEANUP)
    {
        /* Any additional cleanup goes here */
    }
    else
        chilog(WARNING, "In CLOSED state, received unexpected event.");

    return CHITCP_OK;
}

int chitcpd_tcp_state_handle_LISTEN(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == PACKET_ARRIVAL)
    {
       chitcpd_packet_handler_helper(si, entry, event);
    }
    else
        chilog(WARNING, "In LISTEN state, received unexpected event.");

    return CHITCP_OK;
}

int chitcpd_tcp_state_handle_SYN_RCVD(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == PACKET_ARRIVAL)
    {
        chitcpd_packet_handler_helper(si, entry, event);
    }
    else if (event == TIMEOUT_RTX)
    {
        chitcpd_rts_timeout_event_helper(si,entry,event);
    }
    else
        chilog(WARNING, "In SYN_RCVD state, received unexpected event.");

    return CHITCP_OK;
}

int chitcpd_tcp_state_handle_SYN_SENT(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == PACKET_ARRIVAL)
    {
        chitcpd_packet_handler_helper(si, entry, event);
    }
    else if (event == TIMEOUT_RTX)
    {
        chitcpd_rts_timeout_event_helper(si,entry,event);
    }
    else
        chilog(WARNING, "In SYN_SENT state, received unexpected event.");

    return CHITCP_OK;
}

int chitcpd_tcp_state_handle_ESTABLISHED(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == APPLICATION_SEND)
    {
        tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
        circular_buffer_t send_buffer = tcp_data->send;

        int init_count = circular_buffer_count(&send_buffer);
        // Get the data from the send buffer
        uint8_t *data = calloc(1, TCP_MSS);
        uint32_t mss_size = TCP_MSS;
        bool_t block = true;
        // logging circular_buffer_available(&send_buffer)
        chilog(DEBUG, "Size of the send buffer: %d", circular_buffer_count(&send_buffer));
        // Read the data from the send buffer at chunks of MSS size until the buffer is empty.
        while(circular_buffer_count(&send_buffer) > 0)
        {
            chilog(DEBUG, "Size of the send buffer: %d", circular_buffer_count(&send_buffer));
            int data_len = circular_buffer_read(&send_buffer, data, mss_size, block);

            chilog(DEBUG, "Read some data from the send buffer: %d", data_len);
            int effective_window = tcp_data->SND_WND - (tcp_data->SND_NXT - tcp_data->SND_UNA);

            // For testing purposes, print the size of effective send window
            chilog(DEBUG, "Effective send window size: %d", effective_window);


            // Check if the data to be sent is greater than the effective window size
            // if (data_len >= effective_window)
            // {
            //     chilog(DEBUG, "Data to be sent is greater than the effective window size. Dropping the data.");
            //     // we will not drop the data, but rather add it to the 
            //     break;
            // }

            int final_count = circular_buffer_count(&send_buffer);            

            // Construct a packet
            tcp_packet_t *packet = calloc(1, sizeof(tcp_packet_t));
            chitcpd_tcp_packet_create(entry, packet, data, data_len);

            // Get the header
            tcphdr_t *header = TCP_PACKET_HEADER(packet);

            // Fill in the header fields
            header->seq = chitcp_htonl(tcp_data->SND_NXT);
            header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
            header->win = chitcp_htons(tcp_data->RCV_WND);

            // flags
            header->ack = 1;

            

            // Send the packet
            chitcpd_send_tcp_packet(si, entry, packet);
            rts_add(si, entry, event, packet);

            // ask Sasha for help with this part
            // make a copy of the packet to add to the retransmission queue
            // tcp_packet_t *packet_copy = calloc(1, sizeof(tcp_packet_t));
            // memcpy(packet_copy, packet, sizeof(tcp_packet_t));

            // // Add the received packet to the retransmission queue
            // rts_add(si, entry, event
            // // Start the RTS timer
            // struct callback_args *args = (struct callback_args *) calloc(1,sizeof(struct callback_args));
            // args->si = si;
            // args->entry = entry;
            // args->type = RETRANSMISSION;
            // mt_set_timer(tcp_data->multitimer,RTS_TIMER,tcp_data->RTO, default_callback, args);

            // Update the fields of the TCB
            tcp_data->SND_NXT += data_len;
            // tcp_data->SND_UNA += data_len;
            tcp_data->RCV_WND = circular_buffer_capacity(&tcp_data->recv) - circular_buffer_count(&tcp_data->recv);

            // TODO: Add a check that the window of the receiver is not full

            // clear the packet
            //chitcp_tcp_packet_free(packet);
            // do not free until it leaves RTS 
        }



    }
    else if (event == PACKET_ARRIVAL)
    {
        chitcpd_packet_handler_helper(si, entry, event);
    }
    else if (event == APPLICATION_RECEIVE)
    {
        /* Your code goes here */
    }
    else if (event == APPLICATION_CLOSE)
    {
        // Creating TCB and sending SYN packet to the recepient.
        tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
        // CLOSE has been requested, but must wait til buffer is empty to continue.
        tcp_data->closing = TRUE;

        // Only commence CLOSING if the send buffer is empty.
        // Will have to check the tcp_data->closing bool in other parts of the code.
        if (circular_buffer_count(&tcp_data->send) == 0)
        {
            tcp_packet_t *fin_packet = calloc(1, sizeof(tcp_packet_t));
            tcphdr_t *fin_header;
            chitcpd_tcp_packet_create(entry, fin_packet, NULL, 0);
            fin_header = TCP_PACKET_HEADER(fin_packet);

            fin_header->seq = chitcp_htonl(tcp_data->SND_UNA); 
            fin_header->win = chitcp_htons(tcp_data->RCV_WND);
            fin_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
            
            /* Fill in header fields */
            fin_header->fin = 1;
            fin_header->ack = 1;

            // Send SYN packet (1st packet in 3-way handshake)
            chitcpd_send_tcp_packet(si, entry, fin_packet);
            rts_add(si, entry, event, fin_packet);
            // Update the state of the connection to FIN_WAIT_1
            chitcpd_update_tcp_state(si, entry, FIN_WAIT_1);
        }
    }
    else if (event == TIMEOUT_RTX)
    {
        chitcpd_rts_timeout_event_helper(si,entry,event);
    }
    else if (event == TIMEOUT_PST)
    {
        chitcpd_pst_timeout_event_helper(si,entry,event);
    }
    else
        chilog(WARNING, "In ESTABLISHED state, received unexpected event (%i).", event);

    return CHITCP_OK;
}

int chitcpd_tcp_state_handle_FIN_WAIT_1(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == PACKET_ARRIVAL)
    {
        chitcpd_packet_handler_helper(si, entry, event);
    }
    else if (event == APPLICATION_RECEIVE)
    {
        /* Your code goes here */
    }
    else if (event == TIMEOUT_RTX)
    {
        chitcpd_rts_timeout_event_helper(si,entry,event);
    }
    else if (event == TIMEOUT_PST)
    {
        chitcpd_pst_timeout_event_helper(si,entry,event);
    }
    else
       chilog(WARNING, "In FIN_WAIT_1 state, received unexpected event (%i).", event);

    return CHITCP_OK;
}


int chitcpd_tcp_state_handle_FIN_WAIT_2(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == PACKET_ARRIVAL)
    {
        chitcpd_packet_handler_helper(si, entry, event);
    }
    else if (event == APPLICATION_RECEIVE)
    {
        /* Your code goes here */
    }
    else if (event == TIMEOUT_RTX)
    {
      chitcpd_rts_timeout_event_helper(si,entry,event);
    }
    else
        chilog(WARNING, "In FIN_WAIT_2 state, received unexpected event (%i).", event);

    return CHITCP_OK;
}


int chitcpd_tcp_state_handle_CLOSE_WAIT(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == APPLICATION_CLOSE)
    {

                //     // TODO: Add updating the fields of the TCB
            
                // // Construct FIN packet to send together
                // tcp_packet_t *fin_packet = calloc(1, sizeof(tcp_packet_t));
                // chitcpd_tcp_packet_create(entry, fin_packet, NULL, 0);
                // /* Get pointer to header */
                // tcphdr_t *fin_header = TCP_PACKET_HEADER(fin_packet);
                // /* Fill in header fields based on received packet */
                // fin_header->seq = chitcp_htonl(tcp_data->SND_UNA);
                // fin_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
                // fin_header->win = chitcp_htons(tcp_data->RCV_WND);

                // // flags
                // fin_header->ack = 1;
                // fin_header->fin = 1;

                // // Send the send_packet off to the peer socket
                // chitcpd_send_tcp_packet(si, entry, fin_packet);

                // // Update the state of the connection to LAST_ACK
                // chitcpd_update_tcp_state(si, entry, LAST_ACK);


        // Creating TCB and sending SYN packet to the recepient.
        tcp_data_t *tcp_data = &entry->socket_state.active.tcp_data;
        // CLOSE has been requested, but must wait til buffer is empty to continue.
        tcp_data->closing = TRUE;

        // Only commence CLOSING if the send buffer is empty.
        // Will have to check the tcp_data->closing bool in other parts of the code.
        if (circular_buffer_count(&tcp_data->send) == 0)
        {
            tcp_packet_t *fin_packet = calloc(1, sizeof(tcp_packet_t));
            tcphdr_t *fin_header;
            chitcpd_tcp_packet_create(entry, fin_packet, NULL, 0);
            fin_header = TCP_PACKET_HEADER(fin_packet);
            
            fin_header->seq = chitcp_htonl(tcp_data->SND_UNA);
            fin_header->ack_seq = chitcp_htonl(tcp_data->RCV_NXT);
            fin_header->win = chitcp_htons(tcp_data->RCV_WND);
            
            /* Fill in header fields */
            fin_header->ack = 1;
            fin_header->fin = 1;


            chitcpd_send_tcp_packet(si, entry, fin_packet);
            rts_add(si, entry, event, fin_packet);

            // Update the state of the connection to LAST_ACK
            chitcpd_update_tcp_state(si, entry, LAST_ACK);
        }
    }
    else if (event == PACKET_ARRIVAL)
    {
        chitcpd_packet_handler_helper(si, entry, event);
    }
    else if (event == TIMEOUT_RTX)
    {
      chitcpd_rts_timeout_event_helper(si,entry,event);
    }
    else if (event == TIMEOUT_PST)
    {
        chitcpd_pst_timeout_event_helper(si,entry,event);
    }
    else
       chilog(WARNING, "In CLOSE_WAIT state, received unexpected event (%i).", event);

       
    return CHITCP_OK;
}


int chitcpd_tcp_state_handle_CLOSING(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == PACKET_ARRIVAL)
    {
        chitcpd_packet_handler_helper(si, entry, event);
    }
    else if (event == TIMEOUT_RTX)
    {
      chitcpd_rts_timeout_event_helper(si,entry,event);
    }
    else if (event == TIMEOUT_PST)
    {
        chitcpd_pst_timeout_event_helper(si,entry,event);
    }
    else
       chilog(WARNING, "In CLOSING state, received unexpected event (%i).", event);

    return CHITCP_OK;
}


int chitcpd_tcp_state_handle_TIME_WAIT(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    chilog(WARNING, "Running handler for TIME_WAIT. This should not happen.");

    return CHITCP_OK;
}


int chitcpd_tcp_state_handle_LAST_ACK(serverinfo_t *si, chisocketentry_t *entry, tcp_event_type_t event)
{
    if (event == PACKET_ARRIVAL)
    {
        chitcpd_packet_handler_helper(si, entry, event);
    }
    else if (event == TIMEOUT_RTX)
    {
      chitcpd_rts_timeout_event_helper(si,entry,event);
    }
    else if (event == TIMEOUT_PST)
    {
        chitcpd_pst_timeout_event_helper(si,entry,event);
    }
    else
       chilog(WARNING, "In LAST_ACK state, received unexpected event (%i).", event);

    return CHITCP_OK;
}

/*                                                           */
/*     Any additional functions you need should go here      */
/*                                                           */
