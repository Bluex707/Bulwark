# Demo Notes

I tested the tool on a simple calculator program to see how the different protection actions behave.

## Protection levels

The current `level=low` setting triggers when the confidence score is **5 or higher**, so it covers both MEDIUM and HIGH confidence scores. The `level=high` setting triggers at **10 or higher**, covering HIGH only.

| `level` | Trigger condition | `action=terminate` | `action=skip` | `action=decoy` |
|---|---|---|---|---|
| `low` | Score `>= 5` (MEDIUM and HIGH) | Replaces the protected block with `exit(1)` | Replaces the protected block with no code | Replaces the protected block with a call to a stand-in function |
| `high` | Score `>= 10` (HIGH only) | Same behavior | Same behavior | Same behavior |


## Test functions

After running the tool, this is how each function behaved.

### `add`

I treated `add` as a non-sensitive function and didn't protect it. It runs regardless of the confidence score.

### `subtract` ->  decoy action

When the confidence score is `>= 5`, the protected `subtract` implementation is replaced by a decoy call.

In this example, the decoy is `add`, so calling `subtract(a, b)` under the trigger condition produces the result of addition instead.

### `multiply` -> skip action

When the confidence score is `>= 5`, the protected code in `multiply` is skipped.

The generated function looks like this:

```c
int multiply(int a, int b) {
    /* --- DAD_PROTECT(level=low, action=skip) --- */
    if (g_dad_confidence_score >= DAD_THRESHOLD_LOW) {
        /* sensitive block skipped under analysis */
    } else {
        return a * b;
    }
    /* --- end DAD_PROTECT --- */
}
```

When the condition is true, the `return a * b;` statement is not reached. Because `multiply` is declared to return `int`, reaching the end of the function without returning a value causes undefined behavior in C.

In my test, the program displayed `6` for this function. I'm not sure about it but one possible explanation is that the comparison uses a register `eax` to hold the confidence score, and the function then returns with that register still containing `6`. 


### **Question for Dr.Khair**
should i  add a fallback=<value> attribute to DAD_PROTECT (e.g. /* DAD_PROTECT level=low action=skip fallback=0 */) so skip path in non-void functions return something deterministic instead of leaking whatever's left in the return register?

For example:

```c
/* DAD_PROTECT level=low action=skip fallback=0 */
```

### `divide` — terminate action

When the confidence score is `>= 5`, the protected `divide` code is replaced with a termination action.

## Why the program terminated in the debugger

The check is performed inside `dad_init_and_score()`. That function is called at the very beginning of `main()`, before the calculator's normal logic runs:

```c
int main(void) {
    dad_init_and_score();

    /* Actual program logic starts here. */
}
```

Inside `dad_init_and_score()`, the program checks whether the overall confidence score has reached the HIGH threshold:

```c
if (g_dad_confidence_score >= DAD_THRESHOLD_HIGH) {
    fprintf(stderr, "Anomalous runtime environment detected; terminating.\n");
    exit(1);
}
```

If the score is `>= DAD_THRESHOLD_HIGH` at startup, the process exits immediately. This global startup policy is separate from the per-function `DAD_PROTECT` actions described above.

![Screenshot of the logs printed when running inside a debugger](screenshots/1.png)

![Screenshot of the logs printed when running inside a debugger close up](screenshots/2.png)
