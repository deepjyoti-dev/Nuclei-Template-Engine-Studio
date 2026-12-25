NUCLEI // TEMPLATE-STUDIO (C++20)

Defensive C++20 Nuclei template engine, schema validator, and YAML generator. Build, validate, serialize, and dry-run security configuration and HTTP header templates locally in memory—with zero network dependencies.

✨ Features

Strict Type-Safe C++20 Domain Models: Strongly typed structs and enums for NucleiTemplate, TemplateInfo, HttpRequest, Matcher, Severity, MatcherType, and MatcherPart.

Built-in Schema Validator: Checks template IDs (lowercase kebab-case), required metadata fields, HTTP check blocks, and matcher definitions before export or execution.

YAML Generator & Exporter: Serializes templates directly into clean, Nuclei-compatible YAML using standard std::ostringstream.

In-Memory Dry-Run Matcher Engine: Evaluates mock HTTP responses locally with zero networking overhead:

STATUS matching (e.g., 200, 301, 403)

WORD substring matching across HEADER, BODY, or ALL

REGEX pattern matching (case-insensitive via std::regex)

negative: true inversion logic (ideal for detecting missing security headers)

and / or matcher condition combinators

Pre-loaded Defensive Templates: Ships with benign configuration and security header checks:

missing-hsts-header (Strict-Transport-Security)

missing-csp-header (Content-Security-Policy)

x-frame-options-check (X-Frame-Options)

🚀 Build & Run

Option 1: Using g++ (GCC 10+)

g++ -std=c++20 -O2 -Wall -Wextra main.cpp -o nuclei_studio
./nuclei_studio


Option 2: Using clang++ (Clang 12+)

clang++ -std=c++20 -O2 -Wall -Wextra main.cpp -o nuclei_studio
./nuclei_studio


Option 3: Using CMake

Create a CMakeLists.txt in the project root:

cmake_minimum_required(VERSION 3.16)
project(nuclei_studio LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(nuclei_studio main.cpp)


Then build and run:

cmake -B build
cmake --build build
./build/nuclei_studio


📄 Example Output

Generated YAML

id: missing-hsts-header

info:
  name: Missing Strict-Transport-Security Header
  author: security-team
  severity: low
  description: Checks whether the HTTP Strict-Transport-Security (HSTS) header is absent from responses.
  tags: headers,hsts,misconfig

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        part: header
        negative: true
        words:
          - "Strict-Transport-Security:"


Local Dry-Run Evaluation

--- Dry-Run Evaluation Results ---
[FINDING] missing-hsts-header        (low)
    * status(200) -> MATCH
    * word(...) -> NOT FOUND [inverted via negative:true]
[FINDING] missing-csp-header         (info)
    * status(200) -> MATCH
    * word(...) -> NOT FOUND [inverted via negative:true]
[PASS   ] x-frame-options-check      (low)
    * status(200) -> MATCH
    * regex("X-Frame-Options:\s*(DENY|SAMEORIGIN)") -> FOUND [inverted via negative:true]


🛠️ Project Structure

.
├── main.cpp      # Core template models, validator, YAML serializer & dry-run engine
└── README.md     # Project documentation


⚠️ Disclaimer

This project is strictly for defensive security engineering, template validation, and educational purposes. It operates entirely offline against mock HTTP responses and performs no active scanning or network requests.

📄 License

This project is open source and available under the MIT License.
