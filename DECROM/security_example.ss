// Security Vulnerability Example
let user_password: string = "123456";
let admin_secret: string = "admin";
let hash_method: string = "md5";
let sql_query: string = "SELECT * FROM users";
let unsafe_func: string = "gets";
let buffer: safe_array<int32, 10>;
let bad_index: int32 = -5;
let result: int32 = buffer[bad_index];