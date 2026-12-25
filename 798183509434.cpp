#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <sstream>
#include <regex>
#include <algorithm>
#include <iomanip>

namespace nuclei_studio {

enum class Severity {
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

inline std::string to_string(Severity s) {
    switch (s) {
        case Severity::INFO:     return "info";
        case Severity::LOW:      return "low";
        case Severity::MEDIUM:   return "medium";
        case Severity::HIGH:     return "high";
        case Severity::CRITICAL: return "critical";
    }
    return "info";
}

enum class MatcherType {
    STATUS,
    WORD,
    REGEX
};

enum class MatcherPart {
    HEADER,
    BODY,
    ALL
};

struct Matcher {
    MatcherType type;
    MatcherPart part = MatcherPart::ALL;
    std::vector<std::string> words;
    std::vector<std::string> regex_patterns;
    std::vector<int> status_codes;
    bool negative = false; // If true, matches when condition is NOT found (e.g., missing security header)
};

struct HttpRequest {
    std::string method = "GET";
    std::vector<std::string> paths;
    std::string matchers_condition = "and"; // "and" or "or"
    std::vector<Matcher> matchers;
};

struct TemplateInfo {
    std::string name;
    std::string author;
    Severity severity = Severity::INFO;
    std::string description;
    std::vector<std::string> tags;
};

struct NucleiTemplate {
    std::string id;
    TemplateInfo info;
    std::vector<HttpRequest> http;

    // Validate template schema
    std::vector<std::string> validate() const {
        std::vector<std::string> errors;
        if (id.empty()) {
            errors.push_back("Template 'id' cannot be empty.");
        } else if (!std::regex_match(id, std::regex("^[a-z0-9-]+$"))) {
            errors.push_back("Template 'id' must contain only lowercase alphanumeric characters and hyphens.");
        }
        if (info.name.empty()) errors.push_back("info.name cannot be empty.");
        if (info.author.empty()) errors.push_back("info.author cannot be empty.");
        if (http.empty()) errors.push_back("At least one HTTP check block is required.");
        for (size_t i = 0; i < http.size(); ++i) {
            if (http[i].paths.empty()) {
                errors.push_back("http[" + std::to_string(i) + "] must define at least one path.");
            }
            if (http[i].matchers.empty()) {
                errors.push_back("http[" + std::to_string(i) + "] must define at least one matcher.");
            }
        }
        return errors;
    }

    // Export template to YAML format
    std::string to_yaml() const {
        std::ostringstream oss;
        oss << "id: " << id << "\n\n";
        oss << "info:\n";
        oss << "  name: " << info.name << "\n";
        oss << "  author: " << info.author << "\n";
        oss << "  severity: " << to_string(info.severity) << "\n";
        if (!info.description.empty()) {
            oss << "  description: " << info.description << "\n";
        }
        if (!info.tags.empty()) {
            oss << "  tags: ";
            for (size_t i = 0; i < info.tags.size(); ++i) {
                oss << info.tags[i] << (i + 1 < info.tags.size() ? "," : "");
            }
            oss << "\n";
        }

        oss << "\nhttp:\n";
        for (const auto& req : http) {
            oss << "  - method: " << req.method << "\n";
            oss << "    path:\n";
            for (const auto& p : req.paths) {
                oss << "      - \"" << p << "\"\n";
            }
            oss << "    matchers-condition: " << req.matchers_condition << "\n";
            oss << "    matchers:\n";
            for (const auto& m : req.matchers) {
                oss << "      - type: "
                    << (m.type == MatcherType::STATUS ? "status" :
                        m.type == MatcherType::WORD   ? "word" : "regex")
                    << "\n";
                if (m.part != MatcherPart::ALL) {
                    oss << "        part: "
                        << (m.part == MatcherPart::HEADER ? "header" : "body")
                        << "\n";
                }
                if (m.negative) {
                    oss << "        negative: true\n";
                }
                if (!m.status_codes.empty()) {
                    oss << "        status:\n";
                    for (int code : m.status_codes) {
                        oss << "          - " << code << "\n";
                    }
                }
                if (!m.words.empty()) {
                    oss << "        words:\n";
                    for (const auto& w : m.words) {
                        oss << "          - \"" << w << "\"\n";
                    }
                }
                if (!m.regex_patterns.empty()) {
                    oss << "        regex:\n";
                    for (const auto& r : m.regex_patterns) {
                        oss << "          - \"" << r << "\"\n";
                    }
                }
            }
        }
        return oss.str();
    }
};

struct MockHttpResponse {
    int status_code = 200;
    std::string raw_headers;
    std::string body;

    std::string combined() const {
        return raw_headers + "\n\n" + body;
    }
};

struct MatchResult {
    std::string template_id;
    std::string template_name;
    Severity severity;
    bool matched;
    std::vector<std::string> details;
};

class DryRunEngine {
public:
    static bool evaluate_matcher(const Matcher& m, const MockHttpResponse& res, std::string& detail) {
        std::string target;
        if (m.part == MatcherPart::HEADER) target = res.raw_headers;
        else if (m.part == MatcherPart::BODY) target = res.body;
        else target = res.combined();

        bool hit = false;
        if (m.type == MatcherType::STATUS) {
            hit = std::find(m.status_codes.begin(), m.status_codes.end(), res.status_code) != m.status_codes.end();
            detail = "status(" + std::to_string(res.status_code) + ") -> " + (hit ? "MATCH" : "NO MATCH");
        } else if (m.type == MatcherType::WORD) {
            for (const auto& w : m.words) {
                if (target.find(w) != std::string::npos) {
                    hit = true;
                    detail = "word(\"" + w + "\") -> FOUND";
                    break;
                }
            }
            if (!hit) detail = "word(...) -> NOT FOUND";
        } else if (m.type == MatcherType::REGEX) {
            for (const auto& pattern : m.regex_patterns) {
                if (std::regex_search(target, std::regex(pattern, std::regex::icase))) {
                    hit = true;
                    detail = "regex(\"" + pattern + "\") -> FOUND";
                    break;
                }
            }
            if (!hit) detail = "regex(...) -> NOT FOUND";
        }

        if (m.negative) {
            hit = !hit;
            detail += " [inverted via negative:true]";
        }
        return hit;
    }

    static MatchResult evaluate(const NucleiTemplate& tpl, const MockHttpResponse& res) {
        MatchResult result{tpl.id, tpl.info.name, tpl.info.severity, false, {}};

        for (const auto& req : tpl.http) {
            bool req_matched = (req.matchers_condition == "and");
            for (const auto& m : req.matchers) {
                std::string detail;
                bool m_hit = evaluate_matcher(m, res, detail);
                result.details.push_back(detail);

                if (req.matchers_condition == "and") {
                    req_matched = req_matched && m_hit;
                } else {
                    req_matched = req_matched || m_hit;
                }
            }
            if (req_matched) {
                result.matched = true;
                break;
            }
        }
        return result;
    }
};

// Built-in catalog of defensive configuration templates
std::vector<NucleiTemplate> get_builtin_templates() {
    return {
        {
            "missing-hsts-header",
            {
                "Missing Strict-Transport-Security Header",
                "security-team",
                Severity::LOW,
                "Checks whether the HTTP Strict-Transport-Security (HSTS) header is absent from responses.",
                {"headers", "hsts", "misconfig"}
            },
            {
                {
                    "GET",
                    {"{{BaseURL}}"},
                    "and",
                    {
                        {MatcherType::STATUS, MatcherPart::ALL, {}, {}, {200}, false},
                        {MatcherType::WORD, MatcherPart::HEADER, {"Strict-Transport-Security:"}, {}, {}, true}
                    }
                }
            }
        },
        {
            "missing-csp-header",
            {
                "Missing Content-Security-Policy Header",
                "security-team",
                Severity::INFO,
                "Detects responses missing the Content-Security-Policy (CSP) defense-in-depth header.",
                {"headers", "csp", "hardening"}
            },
            {
                {
                    "GET",
                    {"{{BaseURL}}"},
                    "and",
                    {
                        {MatcherType::STATUS, MatcherPart::ALL, {}, {}, {200}, false},
                        {MatcherType::WORD, MatcherPart::HEADER, {"Content-Security-Policy:"}, {}, {}, true}
                    }
                }
            }
        },
        {
            "x-frame-options-check",
            {
                "Missing X-Frame-Options Header",
                "security-team",
                Severity::LOW,
                "Verifies whether X-Frame-Options is omitted to mitigate clickjacking risks.",
                {"headers", "clickjacking", "hardening"}
            },
            {
                {
                    "GET",
                    {"{{BaseURL}}"},
                    "and",
                    {
                        {MatcherType::STATUS, MatcherPart::ALL, {}, {}, {200}, false},
                        {MatcherType::REGEX, MatcherPart::HEADER, {}, {"X-Frame-Options:\\s*(DENY|SAMEORIGIN)"}, {}, true}
                    }
                }
            }
        }
    };
}

} // namespace nuclei_studio

int main() {
    using namespace nuclei_studio;

    auto catalog = get_builtin_templates();

    std::cout << "=== NUCLEI // TEMPLATE-STUDIO (C++20 Defensive Engine) ===\n\n";

    // 1. Validate & print YAML for the first template
    const auto& sample_tpl = catalog[0];
    auto errors = sample_tpl.validate();
    if (!errors.empty()) {
        std::cerr << "Validation errors:\n";
        for (const auto& e : errors) std::cerr << "  - " << e << "\n";
        return 1;
    }

    std::cout << "--- Generated YAML ---\n" << sample_tpl.to_yaml() << "\n";

    // 2. Run local dry-run simulation against a mock HTTP response
    MockHttpResponse mock_res{
        200,
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "X-Frame-Options: DENY\r\n",
        "<html><body><h1>Service Healthy</h1></body></html>"
    };

    std::cout << "--- Dry-Run Evaluation Results ---\n";
    for (const auto& tpl : catalog) {
        auto res = DryRunEngine::evaluate(tpl, mock_res);
        std::cout << "[" << (res.matched ? "FINDING" : "PASS   ") << "] "
                  << std::left << std::setw(26) << res.template_id
                  << " (" << to_string(res.severity) << ")\n";
        for (const auto& d : res.details) {
            std::cout << "    * " << d << "\n";
        }
    }

    return 0;
}