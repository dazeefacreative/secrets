import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy } from "passport-local";
import GoogleStrategy from "passport-google-oauth2";
import session from "express-session";
import env from "dotenv";

const app = express();
const port = 3000;
const saltRounds = 10;
env.config();

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
    cookie:{
      maxAge: 1000 * 60 * 60 * 24
    }
  })
);
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

app.use(passport.initialize());
app.use(passport.session());

const db = new pg.Client({
  user: process.env.PG_USER,
  host: process.env.PG_HOST,
  database: process.env.PG_DATABASE,
  password: process.env.PG_PASSWORD,
  port: process.env.PG_PORT,
});
db.connect();

let message;

app.get("/", (req, res) => {
  res.render("home.ejs");
});

app.get("/login", (req, res) => {
  res.render("login.ejs", {message});
  message = null;
});

app.get("/register", (req, res) => {
  res.render("register.ejs", {message});
  message = null;
});

app.get("/forgetpassword", (req, res) =>{
  res.render("rpassword.ejs", {message});
  message = null;
});

app.get("/settings", (req, res) =>{
  if (req.isAuthenticated()) {
    res.render("settings.ejs", {
      user: req.user,
      message: message
    });
    message = null;
  } else {
    res.redirect("/login");
  }  
})

app.get("/logout", (req, res) => {
  req.logout(function (err) {
    if (err) {
      return next(err);
    }
    res.redirect("/");
  });
});

app.get("/secrets", (req, res) => {
  if (req.isAuthenticated()) {
    res.render("secrets.ejs", {user: req.user});
  } else {
    res.redirect("/login");
  }
});

app.get("/submit", (req, res) => {
  if (req.isAuthenticated()) {
    res.render("submit.ejs", {
      user: req.user,
      message: message
    });
  } else {
    res.redirect("/login");
  }
});

app.get(
  "/auth/google",
  passport.authenticate("google", {
    scope: ["profile", "email"],
  })
);

app.get(
  "/auth/google/secrets",
    passport.authenticate("google", {
    successRedirect: "/secrets",
    failureRedirect: "/login", 
  })
);

app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/secrets",
    failureRedirect: "/login",
  })
);

app.post(
  "/forgetpassword", async (req, res) =>{
  const email = req.body.username;
  const newPassword = req.body.password;
  const displayName = req.body.fullnames;

  try{
    const checkResult = await db.query( "SELECT * FROM users WHERE email = $1 AND LOWER(display_name) LIKE '%' || $2 || '%'",
      [email, displayName.toLowerCase()]
    );

    if (checkResult.rows.length > 0){
      
      bcrypt.hash(newPassword, saltRounds, async (err, hash) => {
        if (err) {
          console.error("Error hashing password:", err);
        } else {
          const result = await db.query(
            "UPDATE users SET password = $1 WHERE email = $2 RETURNING *", 
            [hash, email],
          );
          const user = result.rows[0];
          req.login(user, (err) => {
            res.redirect("/secrets");
          });
        }
      });
    } else {
      message = `Invalid details, ensure email & names are correct, <a href="/register">register<a> new account.`;     
      res.redirect("/forgetpassword") 
    }
  }catch(err){
    console.log(err);
  }

});

app.post(
  "/changepassword", async (req, res) =>{
  const oldPassword = req.body.password
  const newPassword = req.body.newpassword;
  const id = req.user.id

  try{        
    const result = await db.query("SELECT * FROM users WHERE id = $1", [id]);
    const user = result.rows[0];
    const storedHashedPassword = user.password;
   
    bcrypt.compare(oldPassword, storedHashedPassword, (err, valid) => {
    if (err){
      message = "Your old password is incorrect";
      res.redirect("settings.ejs")
    }else{
        bcrypt.hash(newPassword, saltRounds, async (err, hash) => {
        if (err) {
          console.error("Error hashing password:", err);
        } else {
            const newUpdate = await db.query(
              "UPDATE users SET password = $1 WHERE id = $2 RETURNING *", 
              [hash, id],
            );
            const user = newUpdate.rows[0];
            message = "Password successfully changed";
            req.login(user, (err) => {
            res.redirect("/settings");
          });
        }
      });
    }
    });
  }catch(err){
    console.log(err);
  }
})

app.post("/register", async (req, res) => {
  const email = req.body.username;
  const password = req.body.password;
  const displayName = req.body.fullnames;
  const picture = req.body.picture

  try {
    const checkResult = await db.query("SELECT * FROM users WHERE email = $1", [
      email,
    ]);

    if (checkResult.rows.length > 0) {
      message = `You're already a member, goto <a href="/login">login<a> page.`;
      res.redirect("/register");
    } else {
      bcrypt.hash(password, saltRounds, async (err, hash) => {
        if (err) {
          console.error("Error hashing password:", err);
        } else {
          const result = await db.query(
            "INSERT INTO users (email, password, display_name, picture) VALUES ($1, $2, $3, $4) RETURNING *",
            [email, hash, displayName, picture]
          );
          const user = result.rows[0];
          req.login(user, (err) => {
            res.redirect("/secrets");
          });
        }
      });
    }
  } catch (err) {
    console.log(err);
  }
});

app.post("/submit", async (req, res) =>{
  const secret = req.body.secret
  const id = req.user.id

  try{
    const result = await db.query("SELECT * FROM users WHERE id = $1", [id]);
    if(result.rows.length > 0){
      const result = await db.query("UPDATE users SET secret = $1 WHERE id = $2 RETURNING *", [secret, id]);
      const user = result.rows[0];
      req.login(user, (err) =>{
        res.redirect("/secrets")
      })
    }else{
      message = "Technical error, please refresh your page"
      res.redirect("/submit")
    }
  }catch(err){
    console.log(err);
  }
});

passport.use( 
  "local",
  new Strategy(async function verify(username, password, cb) {
    try {
      const result = await db.query("SELECT * FROM users WHERE email = $1 ", [
        username,
      ]);
      if (result.rows.length > 0) {
        const user = result.rows[0];
        const storedHashedPassword = user.password;
        bcrypt.compare(password, storedHashedPassword, (err, valid) => {
          if (err) {
            //Error with password check
            console.error("Error comparing passwords:", err);
            return cb(err);
          } else {
            if (valid) {
              //Passed password check
              return cb(null, user);
            } else {
              //Did not pass password check
              message = `Incorrect Password, <a href="/forgetpassword">Click here<a> to reset password`;
              return cb(null, false);
            }
          }
        });
      } else {
        message = `User not found, goto <a href="/register">registration<a> page.`;
        return cb(null, false);
      }
    } catch (err) {
      console.log(err);
    }
  })
);

passport.use( 
  "google",
  new GoogleStrategy(
    {
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: "http://localhost:3000/auth/google/secrets",
    userProfileURL: "https://www.googleapis.com/oauth2/v3/userinfo",
  }, 
  async (accessToken, refreshToken, profile, cb) => {
    try {
      const result = await db.query("SELECT * FROM users WHERE email = $1", [
        profile.email,
      ]);
      if (result.rows.length === 0) {
        const newUser = await db.query(
          "INSERT INTO users (email, password, display_name, picture) VALUES ($1, $2, $3, $4) RETURNING *",
            [profile.email, "google", profile.displayName, profile.picture]
          );
          const user = newUser.rows[0];
        return cb(null, user);
      } else {
        const user = result.rows[0];
        return cb(null, user);
      }
    } catch (err) {
      return cb(err);
    }
  }
)
);
passport.serializeUser((user, cb) => {
  cb(null, user);
});

passport.deserializeUser((user, cb) => {
  cb(null, user);
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});
