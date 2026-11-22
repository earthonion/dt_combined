#define main dthardware_main
#define find_pid dthardware_find_pid
#include "src/dthardware.c"
#undef find_pid
#undef main

#define main dtnetwork_main
#define find_pid dtnetwork_find_pid
#include "src/dtnetwork.c"
#undef find_pid
#undef main

#define main ssl_pin_bypass_main
#include "src/ssl_pin_bypass.c"
#undef main

#define main oracle_main
#define find_pid oracle_find_pid
#include "src/ncdt_oracle.c"
#undef find_pid
#undef main

int main(void) {
    dthardware_main();
    dtnetwork_main();
    ssl_pin_bypass_main();
    return oracle_main();
}
