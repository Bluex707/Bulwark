/* Example target program: a tiny license-key validator.
 * This is the kind of logic a developer would want to protect from being
 * stepped through in a debugger or traced with Frida.
 */
#include <stdio.h>
#include <string.h>

int validate_license(const char *key) {
    /* Toy check standing in for real validation logic. */
    return strcmp(key, "ABCD-1234-EFGH-5678") == 0;
}

int main(int argc, char **argv) {
    printf("License Checker\n");

    if (argc < 2) {
        printf("Usage: %s <license-key>\n", argv[0]);
        return 1;
    }

    /* Declare outside the protected block: DAD_PROTECT wraps its body in
       its own { } scope, so locals declared *inside* it won't be visible
       after DAD_PROTECT_END (see README "Limitations"). */
    int valid = 0;

    /* DAD_PROTECT level=high action=terminate */
    valid = validate_license(argv[1]);
    if (valid) {
        printf("License valid. Unlocking premium features.\n");
    } else {
        printf("Invalid license.\n");
    }
    /* DAD_PROTECT_END */

    return valid ? 0 : 1;
}
