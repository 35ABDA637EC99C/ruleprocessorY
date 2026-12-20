//
// Created by Vavaldi on 14-8-2021.
//

#ifndef FIRSTPROJECT_RULE_H
#define FIRSTPROJECT_RULE_H


#include <string>
#include <algorithm>

class Rule {
public:
    // Per-candidate state shared by the rules of a single rule line,
    // mirroring hashcat's memory rules (M, X, 4, 6, Q). A fresh Context is
    // created for every word each rule set is applied to.
    struct Context {
        std::string memory;      // word saved by the 'M' (memorize) rule
        bool memory_set = false;
    };

    char rule;
    std::string rule_value_1;
    std::string rule_value_2;
    bool invalid_rule;

    // Precomputed numeric operand values, extracted during construction.
    // Replaces std::function type-erasure with direct switch dispatch in process().
    int int_value_1 = -1;
    int int_value_2 = -1;
    int int_value_3 = -1;

    // Precomputed state for '~' character class rules.
    char tilde_sub_op = 0;
    char tilde_class_char = 0;
    std::string tilde_replace_value;

    Rule(char input_rule, const std::string &input_rule_value_1, const std::string &input_rule_value_2);
    std::string print(int output_channel=0, bool hashcat_output = false);
    void process(std::string& plaintext, Context& ctx);
    void build_rule_processor();
    bool operator==(const Rule& rhs) const;

    static int rule_identify(char);

private:
    [[nodiscard]] bool validate_rule() const;
};

#endif //FIRSTPROJECT_RULE_H
