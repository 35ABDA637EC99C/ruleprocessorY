//
// Created by Vavaldi on 14-8-2021.
//

#include "rule.h"
#include <cctype>
#include <iostream>
#include <cstring>


Rule::Rule(const char input_rule, const std::string& input_rule_value_1, const std::string& input_rule_value_2) {
    rule_value_1 = input_rule_value_1;
    rule_value_2 = input_rule_value_2;
    rule = input_rule;
    invalid_rule = !validate_rule();
    if(invalid_rule) {
        return;
    }
    build_rule_processor(); // may set invalid_rule = true
}

bool Rule::operator==(const Rule& rhs) const
{
    return (rule == rhs.rule) && (rule_value_1 == rhs.rule_value_1) && (rule_value_2 == rhs.rule_value_2);
}

int Rule::rule_identify(char rule_char) {
    switch(rule_char) {
        case ':':
        case 'l':
        case 'u':
        case 'c':
        case 'C':
        case 't':
        case 'r':
        case 'd':
        case 'f':
        case '{':
        case '}':
        case '[':
        case ']':
        case 'k':
        case 'K':
        case 'q':
        case 'E':
        case 'a':  // toggle case recursively (unimplemented no-op in hashcat too)
        case 'M':  // memorize word
        case '4':  // append word saved to memory
        case '6':  // prepend word saved to memory
        case 'Q':  // reject if word equals word saved to memory
        case 'h':  // convert word to lowercase hex
        case 'H':  // convert word to uppercase hex
            return 1;
        case '@':
        case 'T':
        case 'p':
        case 'D':
        case 'Z':
        case 'z':
        case '$':
        case '^':
        case '<':
        case '>':
        case '_':
        case '\'':
        case '!':
        case '/':
        case '(':
        case ')':
        case 'y':
        case 'Y':
        case '-':
        case '+':
        case 'e':
        case '.':
        case ',':
        case 'L':
        case 'R':
            return 2;
        case 's':
        case 'S':
        case 'x':
        case 'O':
        case 'o':
        case 'i':
        case '3':
        case '*':
        case '=':  // reject unless char at N is X
        case '%':  // reject unless char X occurs at least N times
        case 'B':  // add char C to char at N
        case 'v':  // insert char X every N characters
        case 'N':  // replace Nth occurrence of X with Y
        case 'X':  // insert substring of memory
        case '~':  // character class rules (hashcat 7+)
        case 'A':  // insert string STR at position N (hashcat 8.1.0)
            return 3;
        default:
            return -1;
    }
}

bool Rule::validate_rule() const {
    switch(rule) {
        case ':': return true;
        case 'l':
        case 'u':
        case 'c':
        case 'C':
        case 't':
        case 'r':
        case 'd':
        case 'f':
        case '{':
        case '}':
        case '[':
        case ']':
        case 'k':
        case 'K':
        case 'q':
        case 'E':
        case 'a':
        case 'M':
        case '4':
        case '6':
        case 'Q':
        case 'h':
        case 'H':
            if(!(rule_value_1.empty() && rule_value_2.empty())) { // Unary operations should not have rule values.
                return false;
            }
            return true;
        case 'S': // bare 'S' = shift case (hashcat 8.0.0, unary); 'SXY' = replace first occurrence (ruleprocessorY extension)
            return (rule_value_1.empty() && rule_value_2.empty()) || (!rule_value_1.empty() && !rule_value_2.empty());
        case '@':
        case 'T':
        case 'p':
        case 'D':
        case 'Z':
        case 'z':
        case '$':
        case '^':
        case '<':
        case '>':
        case '_':
        case '\'':
        case '!':
        case '/':
        case '(':
        case ')':
        case 'y':
        case 'Y':
        case '-':
        case '+':
        case 'e':
        case '.':
        case ',':
        case 'L':
        case 'R':
            if(rule_value_1.empty() || !rule_value_2.empty()) { // Binary operations should not have 2 rule values.
                return false;
            }
            return true;
        case 's':
        case 'x':
        case 'O':
        case 'o':
        case 'i':
        case '3':
        case '*':
        case '=':
        case '%':
        case 'B':
        case 'v':
        case 'N':
        case 'X':
        case '~':
        case 'A':
            if(rule_value_1.empty() || rule_value_2.empty()) {
                return false;
            }
            return true;
        default:
            return false;
    }
}

// Computes and stores numeric operand values in member variables.
// Sets invalid_rule = true if the rule cannot be built.
// Replaces the previous std::function-returning version to enable direct
// switch dispatch in process() without type-erasure overhead.
void Rule::build_rule_processor() {
    bool value_1_is_numeric = (!rule_value_1.empty() && rule_value_1.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") == std::string::npos);
    bool value_2_is_numeric = (!rule_value_2.empty() && rule_value_2.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") == std::string::npos);

    auto get_number_value = [](const std::string& value)
    {
        static constexpr char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const char* p = strchr(alphabet, value[0]);
        return p ? static_cast<int>(p - alphabet) : -1;
    };

    switch(rule) {
        // Rules with no computed values — nothing to do here.
        case ':': case 'a': case 'l': case 'u': case 'c': case 'C': case 't':
        case 'q': case 'r': case 'k': case 'K': case 'd': case 'f': case '{':
        case '}': case '[': case ']': case 'E': case '@': case '!': case '/':
        case '(': case ')': case 'M': case '4': case '6': case 'Q':
        case 'h': case 'H':
            return;

        case '$': case '^': case 'e':
            return;

        case 'S':
            // Both bare 'S' (shift case) and 'SXY' (replace first occurrence)
            // use rule_value_1/rule_value_2 directly — no precomputation needed.
            return;

        case 's':
            // Single-char vs multi-char replace determined at runtime in process().
            return;

        case 'T':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'p':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'D':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            if(int_value_1 < 0) break;
            return;

        case 'z':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'Z':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '\'':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            if(int_value_1 < 0) break;
            return;

        case 'y':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'Y':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'L':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'R':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '-':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '+':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '.':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case ',':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'i':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'A': {
            std::string pos_str = rule_value_1;
            if (pos_str == "z" || pos_str == "Z") pos_str = "Z";
            if (pos_str.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") != std::string::npos) break;
            int_value_1 = get_number_value(pos_str);
            return;
        }

        case 'O':
            if(!value_1_is_numeric || !value_2_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            int_value_2 = get_number_value(rule_value_2);
            return;

        case 'o':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            if(int_value_1 < 0) break;
            return;

        case '*':
            if(!value_1_is_numeric || !value_2_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            int_value_2 = get_number_value(rule_value_2);
            return;

        case 'x':
            if(!value_1_is_numeric || !value_2_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            int_value_2 = get_number_value(rule_value_2);
            if(int_value_1 < 0 || int_value_2 < 0) break;
            return;

        case '<':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '>':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '_':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '3':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '=':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '%':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'X':
            if(!value_1_is_numeric || rule_value_2.size() != 2) break;
            if(rule_value_2.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") != std::string::npos) break;
            int_value_1 = get_number_value(rule_value_1); // start position in memory
            int_value_2 = get_number_value(rule_value_2.substr(0, 1)); // amount of characters to copy
            if(int_value_2 < 1) break;
            int_value_3 = get_number_value(rule_value_2.substr(1, 1)); // position in word
            return;

        case 'B':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'v':
            if(!value_1_is_numeric) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case 'N':
            if(!value_1_is_numeric || rule_value_2.size() < 2) break;
            int_value_1 = get_number_value(rule_value_1);
            return;

        case '~': {
            const char sub_op = rule_value_1[0];
            char class_char = 0;
            std::string replace_value;
            bool operands_ok = false;
            switch(sub_op) {
                case 's':
                    operands_ok = rule_value_2.size() >= 3 && rule_value_2[0] == '?';
                    class_char = operands_ok ? rule_value_2[1] : 0;
                    replace_value = operands_ok ? rule_value_2.substr(2) : "";
                    break;
                case '@':
                case 'e':
                case '!':
                case '/':
                case '(':
                case ')':
                    operands_ok = rule_value_2.size() >= 2 && rule_value_2[0] == '?';
                    class_char = operands_ok ? rule_value_2[1] : 0;
                    break;
                case '=':
                case '%':
                    operands_ok = rule_value_2.size() >= 3 && rule_value_2[1] == '?' &&
                                  std::string("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ").find(rule_value_2[0]) != std::string::npos;
                    class_char = operands_ok ? rule_value_2[2] : 0;
                    break;
                default:
                    break;
            }
            if(!operands_ok) break;

            tilde_sub_op = sub_op;
            tilde_class_char = class_char;
            tilde_replace_value = std::move(replace_value);

            if(sub_op == '=' || sub_op == '%') {
                int_value_1 = get_number_value(rule_value_2.substr(0, 1));
            }
            return;
        }
    }

    invalid_rule = true;
}

// Character class matching used by the '~' rules (hashcat 7+).
static inline bool class_match(char c, char cls) {
    const auto uc = static_cast<unsigned char>(c);
    switch(cls) {
        case 'l': return islower(uc) != 0;
        case 'u': return isupper(uc) != 0;
        case 'd': return isdigit(uc) != 0;
        case 'h': return isdigit(uc) != 0 || (uc >= 'a' && uc <= 'f');
        case 'H': return isdigit(uc) != 0 || (uc >= 'A' && uc <= 'F');
        case 's': return uc == ' ' || (uc >= '!' && uc <= '/') || (uc >= ':' && uc <= '@') || (uc >= '[' && uc <= '`') || (uc >= '{' && uc <= '~');
        case '?': return c == '?';
        default: return false;
    }
}

void Rule::process(std::string& plaintext, Context& ctx) {
    if(invalid_rule) return;

    switch(rule) {
        case ':':
        case 'a':
            return;

        case 'l':
            transform(plaintext.begin(), plaintext.end(), plaintext.begin(), ::tolower);
            return;

        case 'u':
            transform(plaintext.begin(), plaintext.end(), plaintext.begin(), ::toupper);
            return;

        case 'c':
            if(plaintext.empty()) return;
            transform(plaintext.begin(), plaintext.end(), plaintext.begin(), ::tolower);
            plaintext[0] = char(toupper(plaintext[0]));
            return;

        case 'C':
            if(plaintext.empty()) return;
            transform(plaintext.begin(), plaintext.end(), plaintext.begin(), ::toupper);
            plaintext[0] = char(tolower(plaintext[0]));
            return;

        case 't':
            for (char& i : plaintext) {
                if(islower(static_cast<unsigned char>(i))) {
                    i = char(toupper(i));
                } else if (isupper(static_cast<unsigned char>(i))) {
                    i = char(tolower(i));
                }
            }
            return;

        case 'q':
            for(std::string::size_type i = 0; i < plaintext.size(); ++i) {
                plaintext.insert(i+1, 1, plaintext[i]);
                i++;
            }
            return;

        case 'r':
            reverse(plaintext.begin(), plaintext.end());
            return;

        case 'k':
            if(plaintext.length() < 2) return;
            std::swap(plaintext[0], plaintext[1]);
            return;

        case 'K':
            if(plaintext.length() < 2) return;
            std::swap(plaintext[plaintext.length()-1], plaintext[plaintext.length()-2]);
            return;

        case 'd':
            plaintext += plaintext;
            return;

        case 'f': {
            std::string copy = plaintext;
            reverse(copy.begin(), copy.end());
            plaintext += copy;
            return;
        }

        case '{':
            if(plaintext.empty()) return;
            plaintext += plaintext[0];
            plaintext.erase(0,1);
            return;

        case '}':
            if(plaintext.empty()) return;
            plaintext.insert(0, 1, plaintext.back());
            plaintext.pop_back();
            return;

        case '[':
            plaintext.erase(0, 1);
            return;

        case ']':
            if(plaintext.empty()) return;
            plaintext.erase(plaintext.size()-1, 1);
            return;

        case 'E': {
            bool upper_next = true;
            for(char& c : plaintext) {
                if(c == ' ') {
                    upper_next = true;
                    continue;
                }
                if(upper_next) {
                    c = char(toupper(static_cast<unsigned char>(c)));
                    upper_next = false;
                } else {
                    c = char(tolower(static_cast<unsigned char>(c)));
                }
            }
            if(!plaintext.empty()) plaintext[0] = char(toupper(static_cast<unsigned char>(plaintext[0])));
            return;
        }

        case 'T': {
            const int char_location = int_value_1;
            if(plaintext.empty() || char_location > plaintext.size()-1) return;
            if(islower(static_cast<unsigned char>(plaintext[char_location]))) {
                plaintext[char_location] = char(toupper(plaintext[char_location]));
            } else if (isupper(static_cast<unsigned char>(plaintext[char_location]))) {
                plaintext[char_location] = char(tolower(plaintext[char_location]));
            }
            return;
        }

        case 'p': {
            const int duplicate_count = int_value_1;
            std::string copy = plaintext;
            for(int i=0; i < duplicate_count; i++) {
                plaintext += copy;
            }
            return;
        }

        case 'D': {
            const int char_location = int_value_1;
            if(plaintext.empty() || char_location > plaintext.size()-1) return;
            plaintext.erase(char_location, 1);
            return;
        }

        case 'z': {
            const int duplicate_count = int_value_1;
            for(int i=0; i < duplicate_count; i++) {
                plaintext.insert(0, plaintext.substr(0,1));
            }
            return;
        }

        case 'Z': {
            const int duplicate_count = int_value_1;
            if(plaintext.empty()) return;
            for(int i=0; i < duplicate_count; i++) {
                plaintext += plaintext.substr(plaintext.size()-1, 1);
            }
            return;
        }

        case '\'': {
            const int duplicate_count = int_value_1;
            if(plaintext.empty() || duplicate_count > plaintext.size()-1) return;
            plaintext = plaintext.substr(0, duplicate_count);
            return;
        }

        case 's':
            if(rule_value_1.size() == 1 && rule_value_2.size() == 1) {
                std::replace(plaintext.begin(), plaintext.end(), rule_value_1[0], rule_value_2[0]);
            } else {
                size_t index = 0;
                while(true) {
                    index = plaintext.find(rule_value_1, index);
                    if(index == std::string::npos) break;
                    plaintext = plaintext.replace(index, rule_value_1.size(), rule_value_2);
                    index += rule_value_2.size();
                }
            }
            return;

        case 'S':
            if(rule_value_1.empty() && rule_value_2.empty()) {
                static const unsigned char cshift_lookup[256] = {
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,16,5,16,16,16,17,5,17,25,18,22,16,114,16,16,
                    25,16,114,16,16,16,104,17,18,17,1,1,16,22,16,16,
                    114,32,32,32,32,32,32,32,32,32,32,32,32,32,32,32,
                    32,32,32,32,32,32,32,32,32,32,32,32,32,32,104,114,
                    30,32,32,32,32,32,32,32,32,32,32,32,32,32,32,32,
                    32,32,32,32,32,32,32,32,32,32,32,32,32,32,30,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
                };
                for(char& c : plaintext) {
                    const auto uc = static_cast<unsigned char>(c);
                    c = static_cast<char>(uc ^ cshift_lookup[uc]);
                }
            } else {
                size_t pos = plaintext.find(rule_value_1);
                if(pos != std::string::npos) {
                    plaintext = plaintext.replace(pos, rule_value_1.size(), rule_value_2);
                }
            }
            return;

        case '$':
            plaintext.append(rule_value_1);
            return;

        case '^':
            plaintext.insert(0, rule_value_1);
            return;

        case 'y': {
            const int loc = int_value_1;
            plaintext.insert(0, plaintext.substr(0, loc));
            return;
        }

        case 'Y': {
            const int loc = int_value_1;
            if(loc > plaintext.size()) {
                plaintext += plaintext;
            } else {
                plaintext += plaintext.substr(plaintext.size() - loc);
            }
            return;
        }

        case 'L': {
            const int loc = int_value_1;
            if(loc >= plaintext.size()) return;
            plaintext[loc] = static_cast<char>(static_cast<unsigned char>(plaintext[loc]) << 1);
            return;
        }

        case 'R': {
            const int loc = int_value_1;
            if(loc >= plaintext.size()) return;
            plaintext[loc] = static_cast<char>(static_cast<unsigned char>(plaintext[loc]) >> 1);
            return;
        }

        case '-': {
            const int loc = int_value_1;
            if(loc >= plaintext.size()) return;
            plaintext[loc] = --plaintext[loc];
            return;
        }

        case '+': {
            const int loc = int_value_1;
            if(loc >= plaintext.size()) return;
            plaintext[loc] = ++plaintext[loc];
            return;
        }

        case '@':
            plaintext.erase(std::remove(plaintext.begin(), plaintext.end(), rule_value_1[0]), plaintext.end());
            return;

        case '.': {
            const int loc = int_value_1;
            if(loc+1 >= plaintext.size()) return;
            plaintext[loc] = plaintext[loc+1];
            return;
        }

        case ',': {
            const int loc = int_value_1;
            if(loc < plaintext.size() && loc > 0) {
                plaintext[loc] = plaintext[loc-1];
            }
            return;
        }

        case 'e': {
            if(rule_value_1.empty()) return;
            bool upper_next = true;
            for(char& c : plaintext) {
                if(c == rule_value_1[0]) {
                    upper_next = true;
                    continue;
                }
                if(upper_next) {
                    c = char(toupper(static_cast<unsigned char>(c)));
                    upper_next = false;
                } else {
                    c = char(tolower(static_cast<unsigned char>(c)));
                }
            }
            if(!plaintext.empty()) plaintext[0] = char(toupper(static_cast<unsigned char>(plaintext[0])));
            return;
        }

        case 'i': {
            const int insert_location = int_value_1;
            if(plaintext.empty() || insert_location > plaintext.size()) return;
            plaintext.insert(insert_location, rule_value_2);
            return;
        }

        case 'A': {
            const int insert_location = int_value_1;
            if(insert_location == 0) {
                plaintext.insert(0, rule_value_2);
            } else if(insert_location >= 35) {
                plaintext += rule_value_2;
            } else {
                if(insert_location > plaintext.size()) return;
                plaintext.insert(insert_location, rule_value_2);
            }
            return;
        }

        case 'O': {
            const int start_loc = int_value_1;
            const int delete_amount = int_value_2;
            if(start_loc > plaintext.size()-1 || plaintext.empty()) return;
            if(start_loc + delete_amount < plaintext.size()) {
                plaintext.erase(start_loc, delete_amount);
            }
            return;
        }

        case 'o': {
            const int offset = int_value_1;
            if((offset+rule_value_2.size()-1) > plaintext.size()-1 || plaintext.empty()) return;
            for(size_t i=0; i < rule_value_2.size(); i++) {
                plaintext[offset + i] = rule_value_2[i];
            }
            return;
        }

        case '*': {
            const int swap_1 = int_value_1;
            const int swap_2 = int_value_2;
            if(plaintext.empty() || swap_1 >= plaintext.size() || swap_2 >= plaintext.size()) return;
            std::swap(plaintext[swap_1], plaintext[swap_2]);
            return;
        }

        case 'x': {
            const int start_loc = int_value_1;
            const int keep_amount = int_value_2;
            if(plaintext.empty() || start_loc >= plaintext.size()) return;
            if((start_loc + keep_amount) <= plaintext.size()) {
                plaintext.erase(start_loc + keep_amount, plaintext.size()-(start_loc+keep_amount));
                plaintext.erase(0, start_loc);
            }
            return;
        }

        case '<': {
            const int reject_count = int_value_1;
            if(plaintext.size() <= reject_count) return;
            plaintext = "";
            return;
        }

        case '>': {
            const int reject_count = int_value_1;
            if(plaintext.size() >= reject_count) return;
            plaintext = "";
            return;
        }

        case '_': {
            const int reject_count = int_value_1;
            if(plaintext.size() != reject_count) {
                plaintext = "";
            }
            return;
        }

        case '!':
            if (plaintext.find(rule_value_1) != std::string::npos) {
                plaintext = "";
            }
            return;

        case '/':
            if (plaintext.find(rule_value_1) == std::string::npos) {
                plaintext = "";
            }
            return;

        case '3': {
            const int rule_instance_of_char = int_value_1;
            if(plaintext.empty()) return;
            int n_th_instance_of_char = -1;
            for(char &char_value : plaintext) {
                if(n_th_instance_of_char == rule_instance_of_char) {
                    if (islower(static_cast<unsigned char>(char_value))) {
                        char_value = char(toupper(char_value));
                    } else if (isupper(static_cast<unsigned char>(char_value))) {
                        char_value = char(tolower(char_value));
                    }
                    return;
                }
                if(char_value == rule_value_2[0]) n_th_instance_of_char++;
            }
            return;
        }

        case '(':
            if(plaintext.compare(0, rule_value_1.size(), rule_value_1) != 0) {
                plaintext = "";
            }
            return;

        case ')':
            if(plaintext.size() < rule_value_1.size() ||
               plaintext.compare(plaintext.size()-rule_value_1.size(), rule_value_1.size(), rule_value_1) != 0) {
                plaintext = "";
            }
            return;

        case '=': {
            const int char_location = int_value_1;
            if(char_location+1 > plaintext.size() ||
               plaintext.compare(char_location, rule_value_2.size(), rule_value_2) != 0) {
                plaintext = "";
            }
            return;
        }

        case '%': {
            const int required_amount = int_value_1;
            if(required_amount+1 > plaintext.size()) {
                plaintext = "";
                return;
            }
            size_t occurrence_count = 0;
            size_t index = 0;
            while((index = plaintext.find(rule_value_2, index)) != std::string::npos) {
                occurrence_count++;
                index += rule_value_2.size();
            }
            if(occurrence_count < required_amount) {
                plaintext = "";
            }
            return;
        }

        case 'M':
            ctx.memory = plaintext;
            ctx.memory_set = true;
            return;

        case '4':
            if(!ctx.memory_set) {
                plaintext = "";
                return;
            }
            plaintext += ctx.memory;
            return;

        case '6':
            if(!ctx.memory_set) {
                plaintext = "";
                return;
            }
            plaintext = ctx.memory + plaintext;
            return;

        case 'Q':
            if(ctx.memory_set && plaintext == ctx.memory) {
                plaintext = "";
            }
            return;

        case 'X': {
            const int mem_start = int_value_1;
            const int copy_amount = int_value_2;
            const int insert_location = int_value_3;
            if(!ctx.memory_set ||
               insert_location > plaintext.size() ||
               mem_start > ctx.memory.size() ||
               mem_start + copy_amount > ctx.memory.size()) {
                plaintext = "";
                return;
            }
            plaintext.insert(insert_location, ctx.memory.substr(mem_start, copy_amount));
            return;
        }

        case 'B': {
            const int char_location = int_value_1;
            if(char_location >= plaintext.size()) return;
            plaintext[char_location] = static_cast<char>(static_cast<unsigned char>(plaintext[char_location]) + static_cast<unsigned char>(rule_value_2[0]));
            return;
        }

        case 'h': {
            static const char tbl[] = "0123456789abcdef";
            std::string hex;
            hex.reserve(plaintext.size() * 2);
            for(char c : plaintext) {
                const auto uc = static_cast<unsigned char>(c);
                hex += tbl[uc >> 4];
                hex += tbl[uc & 15];
            }
            plaintext = std::move(hex);
            return;
        }

        case 'H': {
            static const char tbl[] = "0123456789ABCDEF";
            std::string hex;
            hex.reserve(plaintext.size() * 2);
            for(char c : plaintext) {
                const auto uc = static_cast<unsigned char>(c);
                hex += tbl[uc >> 4];
                hex += tbl[uc & 15];
            }
            plaintext = std::move(hex);
            return;
        }

        case 'v': {
            const int interval = int_value_1;
            if(interval == 0) return;
            if(interval >= plaintext.size()+1) return;
            std::string result;
            result.reserve(plaintext.size() + (plaintext.size() / interval + 1) * rule_value_2.size());
            for(size_t i = 0; i < plaintext.size(); i++) {
                result += plaintext[i];
                if((i + 1) % interval == 0) {
                    result += rule_value_2;
                }
            }
            plaintext = std::move(result);
            return;
        }

        case 'N': {
            const int occurrence = int_value_1;
            const char old_char = rule_value_2[0];
            const std::string new_value = rule_value_2.substr(1);
            int occurrence_count = 0;
            for(size_t i = 0; i < plaintext.size(); i++) {
                if(plaintext[i] != old_char) continue;
                if(occurrence_count == occurrence) {
                    plaintext.replace(i, 1, new_value);
                    break;
                }
                occurrence_count++;
            }
            return;
        }

        case '~':
            switch(tilde_sub_op) {
                case 's': {
                    std::string result;
                    result.reserve(plaintext.size());
                    for(char c : plaintext) {
                        if(class_match(c, tilde_class_char)) {
                            result += tilde_replace_value;
                        } else {
                            result += c;
                        }
                    }
                    plaintext = std::move(result);
                    return;
                }
                case '@':
                    plaintext.erase(std::remove_if(plaintext.begin(), plaintext.end(),
                        [this](char c){ return class_match(c, tilde_class_char); }), plaintext.end());
                    return;
                case 'e': {
                    bool upper_next = true;
                    for(char& c : plaintext) {
                        if(class_match(c, tilde_class_char)) {
                            upper_next = true;
                            continue;
                        }
                        if(upper_next) {
                            c = char(toupper(static_cast<unsigned char>(c)));
                            upper_next = false;
                        } else {
                            c = char(tolower(static_cast<unsigned char>(c)));
                        }
                    }
                    if(!plaintext.empty()) plaintext[0] = char(toupper(static_cast<unsigned char>(plaintext[0])));
                    return;
                }
                case '!':
                    for(char c : plaintext) {
                        if(class_match(c, tilde_class_char)) {
                            plaintext = "";
                            return;
                        }
                    }
                    return;
                case '/':
                    for(char c : plaintext) {
                        if(class_match(c, tilde_class_char)) return;
                    }
                    plaintext = "";
                    return;
                case '(':
                    if(plaintext.empty() || !class_match(plaintext[0], tilde_class_char)) {
                        plaintext = "";
                    }
                    return;
                case ')':
                    if(plaintext.empty() || !class_match(plaintext.back(), tilde_class_char)) {
                        plaintext = "";
                    }
                    return;
                case '=': {
                    const int class_position = int_value_1;
                    if(class_position+1 > plaintext.size() || !class_match(plaintext[class_position], tilde_class_char)) {
                        plaintext = "";
                    }
                    return;
                }
                case '%': {
                    const int required_amount = int_value_1;
                    if(required_amount+1 > plaintext.size()) {
                        plaintext = "";
                        return;
                    }
                    int occurrence_count = 0;
                    for(char c : plaintext) {
                        if(class_match(c, tilde_class_char)) occurrence_count++;
                    }
                    if(occurrence_count < required_amount) {
                        plaintext = "";
                    }
                    return;
                }
            }
            return;
    }
}

std::string Rule::print(int output_channel, bool hashcat_output) {  // 0 = stdout, 1 = error, 2 = return
    std::string debug_string;

    // Determine if copies are needed (i.e., if any character replacement will occur).
    // Slash replacement applies to case-3 multi-byte rules when not using hashcat output.
    const bool slash_applies = Rule::rule_identify(rule) == 3 && !hashcat_output &&
                                (rule_value_1.size() > 1 || rule_value_2.size() > 1);

    const bool r1_has_tab = rule_value_1.find('\t') != std::string::npos;
    const bool r2_has_tab = rule_value_2.find('\t') != std::string::npos;
    const bool r1_has_space = hashcat_output && rule_value_1.find(' ') != std::string::npos;
    const bool r2_has_space = hashcat_output && rule_value_2.find(' ') != std::string::npos;
    const bool r1_has_slash = slash_applies && rule_value_1.find('/') != std::string::npos;
    const bool r2_has_slash = slash_applies && rule_value_2.find('/') != std::string::npos;

    const bool need_copy_1 = r1_has_tab || r1_has_space || r1_has_slash;
    const bool need_copy_2 = r2_has_tab || r2_has_space || r2_has_slash;

    std::string rule_1_storage, rule_2_storage;
    if (need_copy_1) {
        rule_1_storage = rule_value_1;
        if (r1_has_tab) {
            size_t pos = rule_1_storage.find('\t');
            rule_1_storage.replace(pos, 1, "\\x09");
        }
        if (r1_has_space) {
            size_t pos = rule_1_storage.find(' ');
            rule_1_storage.replace(pos, 1, "\\x20");
        }
        if (r1_has_slash) {
            size_t pos = rule_1_storage.find('/');
            rule_1_storage.replace(pos, 1, "\\/");
        }
    }
    if (need_copy_2) {
        rule_2_storage = rule_value_2;
        if (r2_has_tab) {
            size_t pos = rule_2_storage.find('\t');
            rule_2_storage.replace(pos, 1, "\\x09");
        }
        if (r2_has_space) {
            size_t pos = rule_2_storage.find(' ');
            rule_2_storage.replace(pos, 1, "\\x20");
        }
        if (r2_has_slash) {
            size_t pos = rule_2_storage.find('/');
            rule_2_storage.replace(pos, 1, "\\/");
        }
    }

    const std::string& rule_1_copy = need_copy_1 ? rule_1_storage : rule_value_1;
    const std::string& rule_2_copy = need_copy_2 ? rule_2_storage : rule_value_2;

    switch(Rule::rule_identify(rule)) {
        case 1:
            if (output_channel == 0) {
                std::cout << rule;
            } else if (output_channel == 1) {
                std::cerr << rule;
            } else if (output_channel == 2) {
                debug_string += rule;
            }
            break;
        case 2:
            if (output_channel == 0) {
                std::cout << rule << rule_1_copy;
            } else if (output_channel == 1) {
                std::cerr << rule << rule_1_copy;
            } else if (output_channel == 2) {
                debug_string += rule;
                debug_string += rule_1_copy;
            }
            break;
        case 3:
            if (rule == 'A' && hashcat_output) {  // hashcat 8.1.0 format: AN"STR"
                std::string str_copy = rule_2_copy;
                char delim = '"';
                if (str_copy.find('"') != std::string::npos) delim = '/';
                if (output_channel == 0) {
                    std::cout << rule << rule_1_copy << delim << str_copy << delim;
                } else if (output_channel == 1) {
                    std::cerr << rule << rule_1_copy << delim << str_copy << delim;
                } else if (output_channel == 2) {
                    debug_string += rule;
                    debug_string += rule_1_copy;
                    debug_string += delim;
                    debug_string += str_copy;
                    debug_string += delim;
                }
                break;
            }
            if (rule_value_1.size() > 1) {  // if the first rule is multi-byte
                if (output_channel == 0) {
                    std::cout << rule << '/' << rule_1_copy << '/' << rule_2_copy;
                } else if (output_channel == 1) {
                    std::cerr << rule << '/' << rule_1_copy << '/' << rule_2_copy;
                } else if (output_channel == 2) {
                    debug_string += rule;
                    debug_string += '/';
                    debug_string += rule_1_copy;
                    debug_string += '/';
                    debug_string += rule_2_copy;
                }
            } else if (rule_value_2.size() > 1) {  // if the second rule is multi-byte
                if (output_channel == 0) {
                    if (hashcat_output) {
                        std::cout << rule << rule_1_copy << rule_2_copy;
                    } else {
                        std::cout << rule << '/' << rule_1_copy << '/' << rule_2_copy;
                    }
                } else if (output_channel == 1) {
                    if (hashcat_output) {
                        std::cerr << rule << rule_1_copy << rule_2_copy;
                    } else {
                        std::cerr << rule << '/' << rule_1_copy << '/' << rule_2_copy;
                    }
                } else if (output_channel == 2) {
                    debug_string += rule;
                    if (!hashcat_output) debug_string += '/';
                    debug_string += rule_1_copy;
                    if (!hashcat_output) debug_string += '/';
                    debug_string += rule_2_copy;
                }
            } else { // rule 1 is not multi-byte
                if (output_channel == 0) {
                    std::cout << rule << rule_1_copy << rule_2_copy;
                } else if (output_channel == 1) {
                    std::cerr << rule << rule_1_copy << rule_2_copy;
                } else if (output_channel == 2) {
                    debug_string += rule;
                    debug_string += rule_1_copy;
                    debug_string += rule_2_copy;
                }
            }
            break;
    }
    return debug_string;
}
