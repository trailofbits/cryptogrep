

class StringUtil:

    @staticmethod
    def nof_uppercase_chars(input_str) -> int:
        return len([c for c in input_str if c.isupper()])

    @staticmethod
    def nof_lowercase_chars(input_str: str) -> int:
        return len([c for c in input_str if c.islower()])

    @staticmethod
    def is_snake_case(input_str: str) -> bool:
        return "_" in input_str and input_str == input_str.islower()

    @staticmethod
    def is_camel_case(input_str: str) -> bool:
        return (
            StringUtil.nof_uppercase_chars(input_str) > 0 and
            StringUtil.nof_lowercase_chars(input_str) > 0
        )
