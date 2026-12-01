
const { app } = require("@azure/functions");
const { CosmosClient } = require("@azure/cosmos");
const bcrypt = require("bcryptjs");

let container;

function getContainer() {
    if (!container) {
        const client = new CosmosClient(
            process.env.CosmosConnectionString
        );

        container = client
            .database("UserDB")
            .container("Users");
    }

    return container;
}

function response(status, message) {
    return {
        status,
        headers: { "Content-Type": "application/json" },
        jsonBody: { message }
    };
}

// SIGNUP FUNCTION
app.http("signup", {
    methods: ["POST"],
    authLevel: "anonymous",
    route: "signup",
    handler: async (request, context) => {
        try {
            const { name, email, password } = await request.json();

            if (!name || !email || !password || password.length < 8) {
                return response(
                    400,
                    "Name, email and password of at least 8 characters are required."
                );
            }

            const cleanEmail = email.trim().toLowerCase();
            const users = getContainer();

            const passwordHash = await bcrypt.hash(password, 10);

            await users.items.create({
                id: cleanEmail,
                name: name.trim(),
                email: cleanEmail,
                passwordHash,
                createdAt: new Date().toISOString()
            });

            return response(201, "Account created successfully!");
        } catch (error) {
            if (error.code === 409) {
                return response(409, "Email already registered.");
            }

            context.log.error("Signup error:", error);
            return response(500, "Signup failed. Please try again.");
        }
    }
});

// LOGIN FUNCTION
app.http("login", {
    methods: ["POST"],
    authLevel: "anonymous",
    route: "login",
    handler: async (request, context) => {
        try {
            const { email, password } = await request.json();

            if (!email || !password) {
                return response(400, "Email and password are required.");
            }

            const cleanEmail = email.trim().toLowerCase();
            const users = getContainer();

            let result;

            try {
                result = await users.item(cleanEmail, cleanEmail).read();
            } catch (error) {
                if (error.code === 404) {
                    return response(401, "Invalid email or password.");
                }
                throw error;
            }

            const user = result.resource;

            const validPassword = await bcrypt.compare(
                password,
                user.passwordHash
            );

            if (!validPassword) {
                return response(401, "Invalid email or password.");
            }

            return response(200, "Login successful! Welcome " + user.name);
        } catch (error) {
            context.log.error("Login error:", error);
            return response(500, "Login failed. Please try again.");
        }
    }
});
