#include <string.h>
#include <stdio.h>

int to_fuzz_check_input(char* inp) {
    printf("Begin checking! \n");
	char _bf[20];
	strcpy(_bf, inp);
    printf("Large string %s\n", _bf);
	return 1;
}

// int main(int argc, char** argv) {
//     if (argc != 2) {
//         return 1;
//     }

//     char* _dangerous_input = argv[1];

//     if (_dangerous_input[0] == 'A') {
// 	    printf("Input starts with A. Bravo\n");
// 	    return 1;
//     }
//     to_fuzz_check_input(_dangerous_input);
// 	printf("Everything was good!\n");
//     return 0;
// }


int main(int argc, char *argv[]) {
    // Define a buffer of size 20
    char buffer[100];

    // Check if command line arguments are passed
    if (argc < 2) {
        printf("Usage: %s <string>\n", argv[0]);
        return 1;
    }
    // Open the file passed as the first argument
    FILE *file = fopen(argv[1], "rb");
    if (file == NULL) {
        perror("Error opening file");
        return 1;
    }

    // Read the bytes from the file into the buffer
    size_t bytesRead = fread(buffer, 1, 150, file);
    if (bytesRead == 0 && !feof(file)) {
        perror("Error reading file");
        fclose(file);
        return 1;
    }

    // Null-terminate the buffer
    // buffer[bytesRead];
    to_fuzz_check_input(buffer);
    // Close the file
    fclose(file);
    // Display string
    printf("You entered: %s\n", buffer   );

    return 0;
}