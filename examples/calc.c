#include <stdio.h>

int add(int a, int b) {
    return a + b;
}

#define subtract_decoy() add(a, b)

int subtract(int a, int b) {
/* DAD_PROTECT level=low action=decoy decoy=subtract_decoy */
    return a - b;
/* DAD_PROTECT_END */
}

 

int multiply(int a, int b) {
/* DAD_PROTECT level=low action=skip */
    return a * b;
/* DAD_PROTECT_END */
}



double divide(int a, int b) {
/* DAD_PROTECT level=low action=terminate */
    return (double)a / b;
/* DAD_PROTECT_END */
}





int main(void) {
    int num1, num2;
    char op;

    while (1) {
        printf("Enter an operator (+, -, *, /) or 'q' to quit: ");
        scanf(" %c", &op);

        if (op == 'q') {
            printf("Goodbye!\n");
            break;
        }

        printf("Enter first number: ");
        if (scanf("%d", &num1) != 1) { while (getchar() != '\n'); continue; }

        printf("Enter second number: ");
        if (scanf("%d", &num2) != 1) { while (getchar() != '\n'); continue; }

        switch (op) {
            case '+': printf("Result: %d\n", add(num1, num2)); break;
            case '-': printf("Result: %d\n", subtract(num1, num2)); break;
            case '*': printf("Result: %d\n", multiply(num1, num2)); break;
            case '/':
                if (num2 == 0) printf("Error: Cannot divide by zero.\n");
                else printf("Result: %.2f\n", divide(num1, num2));
                break;
            default: printf("Invalid operator!\n");
        }
    }
    return 0;
}
