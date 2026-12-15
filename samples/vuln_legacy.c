/* DELIBERATELY VULNERABLE C sample for TrustPatch demos/tests. NEVER deploy. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *DB_PASSWORD = "SuperSecretC_Password99!";

void read_username(void) {
    char buf[32];
    gets(buf);
    printf("User: %s\n", buf);
}

void copy_tag(const char *input) {
    char tag[16];
    strcpy(tag, input);
}

void run_check(const char *arg) {
    char cmd[128];
    sprintf(cmd, "ping -c 1 %s", arg);
    system(cmd);
}
