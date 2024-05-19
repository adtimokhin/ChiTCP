Project 2 Resubmission
======================

Team members:
- Luke Hermann (lukehermann)
- Aleksandr (Sasha) Timokhin (adtimokhin)

Resubmission for:
[ ] Project 2A
[X] Project 2B

Rubric items you have addressed
-------------------------------

Note: We adressed all of the items in the Rubrics except for the Out-of-Order.
Since the changes made were very major, we have specified the functions
implemented under "Substantial new code added to your submission" as well.


1.Not doing Go-back-N
Introduced chitcpd_rts_timeout_event_helper() [tcp.c 421:446] to handle
retransmitting all segments in a while loop of the function.

2.Not backing off the RTO each time a timeout happens (or backing it off incorrectly)
Introduced chitcpd_rts_timeout_event_helper() [tcp.c 421:446] 
to calculate RTO each time a timeout happens.

3.Did not actually implement the persist timer
Implemented and setting persist timer in tcp.c file.
Working with the timer on lines [723:733], [496:501] and also in a function
chitcpd_pst_timeout_event_helper()[tcp.c 461:503].

4.[Major issue] Not doing any RTT estimation
Implemented RTT estimation in recalculate_rts_vars() [tcp.c 212:246]

Rubric items you have NOT addressed
-----------------------------------
Did not actually implement out-of-order delivery

Substantial new code added to your submission
---------------------------------------------
Modified file: tcp.c

Added functions rts_add(), recalculate_rts_vars(), rts_remove()
to implement managing the retransmission queue.

Added function chitcpd_rts_timeout_event_helper() to handle retransmission timeout.

Added funcion chitcpd_pst_timeout_event_helper() to handle sending a probe
packet to the TCP receiver and restarts the PERSIST timer.

Added function recalculate_rts_vars() to handle RTT estimation.

Added function default_callback() to handle sending probe segments


Modified files: tcp.c, multitimer.c

Added functions mt_set_timer(), mt_cancel_timer(), end_of_timer()
mt_thread_function(), add_nanoseconds()  
and implemented functions from multitimer.h
to implement managing the timer thread.


Changes made to pass additional tests
-------------------------------------
The only tests we were passing previously were the Timer API tests, so all new 
changes causing us to pass more tests are included in the "Substantial new code 
added to your submission" section.


Other changes
-------------
n/a