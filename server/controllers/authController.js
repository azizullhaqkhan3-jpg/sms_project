const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const prisma = require("../utils/prisma");

const failedLoginAttempts = new Map();
const MAX_FAILED_LOGIN_ATTEMPTS = 3;
const INITIAL_LOGIN_LOCKOUT_MS = 30_000;
const LOGIN_LOCKOUT_ENABLED = !(
  ["development", "test"].includes(process.env.NODE_ENV) &&
  process.env.DISABLE_LOGIN_LOCKOUT === "true"
);

// =====================================================
// GENERATE JWT TOKEN
// =====================================================

const generateToken = (user, studentId = null) => {
  const payload = {
    id: user.id,
    role: user.role,
  };

  // Student ID only for student accounts
  if (
    String(user.role).toUpperCase() === "STUDENT" &&
    studentId
  ) {
    payload.studentId = Number(studentId);
  }

  return jwt.sign(
    payload,
    process.env.JWT_SECRET,
    {
      expiresIn: "7d",
    }
  );
};

// =====================================================
// REGISTER
// =====================================================

const register = async (req, res) => {
  try {
    const {
      name,
      email,
      password,
      phone,
      rollNumber,
      dateOfBirth,
      gender,
      parentName,
      parentPhone,
      address,
      classId,
      sectionId,
    } = req.body;

    // -------------------------------------------------
    // Required fields
    // -------------------------------------------------

    if (!name || !email || !password) {
      return res.status(400).json({
        success: false,
        message:
          "Name, email and password are required",
      });
    }

    // -------------------------------------------------
    // Name validation
    // -------------------------------------------------

    if (
      typeof name !== "string" ||
      name.trim().length < 2
    ) {
      return res.status(400).json({
        success: false,
        message:
          "Name must be at least 2 characters",
      });
    }

    // -------------------------------------------------
    // Email validation
    // -------------------------------------------------

    if (
      typeof email !== "string" ||
      !email.trim()
    ) {
      return res.status(400).json({
        success: false,
        message: "Valid email is required",
      });
    }

    // -------------------------------------------------
    // Password validation
    // -------------------------------------------------

    if (
      typeof password !== "string" ||
      password.length < 8
    ) {
      return res.status(400).json({
        success: false,
        message:
          "Password must be at least 8 characters",
      });
    }

    // -------------------------------------------------
    // Normalize email
    // -------------------------------------------------

    const normalizedEmail =
      email.trim().toLowerCase();

    // -------------------------------------------------
    // Check existing user
    // -------------------------------------------------

    const existingUser =
      await prisma.user.findUnique({
        where: {
          email: normalizedEmail,
        },
      });

    if (existingUser) {
      return res.status(409).json({
        success: false,
        message: "Email already exists",
      });
    }

    // -------------------------------------------------
    // PUBLIC REGISTRATION = STUDENT ONLY
    // -------------------------------------------------

    const selectedRole = "STUDENT";

    // -------------------------------------------------
    // Student validation
    // -------------------------------------------------

    if (!rollNumber || !String(rollNumber).trim()) {
      return res.status(400).json({
        success: false,
        message: "Roll number is required for student registration",
      });
    }

    const normalizedRollNumber =
      String(rollNumber).trim();

    // Check duplicate roll number
    const existingStudent =
      await prisma.student.findUnique({
        where: {
          rollNumber: normalizedRollNumber,
        },
      });

    if (existingStudent) {
      return res.status(409).json({
        success: false,
        message: "Roll number already exists",
      });
    }

    // -------------------------------------------------
    // Parse class ID
    // -------------------------------------------------

    let parsedClassId = null;

    if (
      classId !== undefined &&
      classId !== null &&
      classId !== ""
    ) {
      parsedClassId = Number(classId);

      if (
        !Number.isInteger(parsedClassId) ||
        parsedClassId <= 0
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid classId",
        });
      }

      const schoolClass =
        await prisma.schoolClass.findUnique({
          where: {
            id: parsedClassId,
          },
        });

      if (!schoolClass) {
        return res.status(404).json({
          success: false,
          message: "Class not found",
        });
      }
    }

    // -------------------------------------------------
    // Parse section ID
    // -------------------------------------------------

    let parsedSectionId = null;

    if (
      sectionId !== undefined &&
      sectionId !== null &&
      sectionId !== ""
    ) {
      parsedSectionId = Number(sectionId);

      if (
        !Number.isInteger(parsedSectionId) ||
        parsedSectionId <= 0
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid sectionId",
        });
      }

      const section =
        await prisma.section.findUnique({
          where: {
            id: parsedSectionId,
          },
        });

      if (!section) {
        return res.status(404).json({
          success: false,
          message: "Section not found",
        });
      }

      // Make sure section belongs to selected class
      if (
        parsedClassId &&
        section.classId !== parsedClassId
      ) {
        return res.status(400).json({
          success: false,
          message:
            "Selected section does not belong to selected class",
        });
      }
    }

    // -------------------------------------------------
    // Gender validation
    // -------------------------------------------------

    let selectedGender = null;

    if (
      gender !== undefined &&
      gender !== null &&
      gender !== ""
    ) {
      const normalizedGender =
        String(gender).toUpperCase();

      if (
        !["MALE", "FEMALE"].includes(
          normalizedGender
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid gender",
        });
      }

      selectedGender = normalizedGender;
    }

    // -------------------------------------------------
    // Date validation
    // -------------------------------------------------

    let parsedDateOfBirth = null;

    if (
      dateOfBirth !== undefined &&
      dateOfBirth !== null &&
      dateOfBirth !== ""
    ) {
      parsedDateOfBirth = new Date(dateOfBirth);

      if (
        Number.isNaN(
          parsedDateOfBirth.getTime()
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid dateOfBirth",
        });
      }
    }

    // -------------------------------------------------
    // Hash password
    // -------------------------------------------------

    const hashedPassword =
      await bcrypt.hash(password, 12);

    // =================================================
    // CREATE USER + STUDENT
    // =================================================

    const result =
      await prisma.$transaction(
        async (tx) => {
          const user =
            await tx.user.create({
              data: {
                name: name.trim(),
                email: normalizedEmail,
                password: hashedPassword,
                role: selectedRole,
                phone:
                  typeof phone === "string" &&
                  phone.trim()
                    ? phone.trim()
                    : null,
              },
            });

          const student =
            await tx.student.create({
              data: {
                userId: user.id,
                rollNumber:
                  normalizedRollNumber,
                dateOfBirth:
                  parsedDateOfBirth,
                gender: selectedGender,
                parentName:
                  typeof parentName === "string" &&
                  parentName.trim()
                    ? parentName.trim()
                    : null,
                parentPhone:
                  typeof parentPhone === "string" &&
                  parentPhone.trim()
                    ? parentPhone.trim()
                    : null,
                address:
                  typeof address === "string" &&
                  address.trim()
                    ? address.trim()
                    : null,
                classId: parsedClassId,
                sectionId: parsedSectionId,
              },
            });

          return {
            user,
            student,
          };
        }
      );

    // -------------------------------------------------
    // Generate token with studentId
    // -------------------------------------------------

    const token = generateToken(
      result.user,
      result.student.id
    );

    // -------------------------------------------------
    // Response
    // -------------------------------------------------

    return res.status(201).json({
      success: true,
      message: "Registration successful",
      token,

      user: {
        id: result.user.id,
        name: result.user.name,
        email: result.user.email,
        role: result.user.role,
        phone: result.user.phone,
      },

      student: {
        id: result.student.id,
        rollNumber:
          result.student.rollNumber,
        classId: result.student.classId,
        sectionId:
          result.student.sectionId,
      },
    });
  } catch (error) {
    console.error(
      "REGISTER ERROR:",
      error
    );

    return res.status(500).json({
      success: false,
      message:
        "Server error during registration",
    });
  }
};

// =====================================================
// LOGIN
// =====================================================

const login = async (req, res) => {
  try {
    const {
      email,
      password,
    } = req.body;

    // -------------------------------------------------
    // Validation
    // -------------------------------------------------

    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message:
          "Email and password are required",
      });
    }

    if (typeof email !== "string") {
      return res.status(400).json({
        success: false,
        message: "Invalid email",
      });
    }

    if (typeof password !== "string") {
      return res.status(400).json({
        success: false,
        message: "Invalid password",
      });
    }

    const normalizedEmail =
      email.trim().toLowerCase();

    let attemptRecord = LOGIN_LOCKOUT_ENABLED
      ? failedLoginAttempts.get(normalizedEmail)
      : null;

    if (LOGIN_LOCKOUT_ENABLED && !attemptRecord) {
      attemptRecord = {
        failures: 0,
        lockouts: 0,
        lockedUntil: 0,
      };
      failedLoginAttempts.set(normalizedEmail, attemptRecord);
    }

    if (
      LOGIN_LOCKOUT_ENABLED &&
      attemptRecord.lockedUntil > Date.now()
    ) {
      const retryAfterSeconds = Math.ceil(
        (attemptRecord.lockedUntil - Date.now()) / 1000
      );

      res.set("Retry-After", String(retryAfterSeconds));
      return res.status(429).json({
        success: false,
        message: `Too many failed attempts. Try again in ${retryAfterSeconds} seconds.`,
        retryAfterSeconds,
      });
    }

    const recordFailedAttempt = () => {
      attemptRecord.failures += 1;

      if (attemptRecord.failures >= MAX_FAILED_LOGIN_ATTEMPTS) {
        attemptRecord.failures = 0;
        attemptRecord.lockouts += 1;
        attemptRecord.lockedUntil =
          Date.now() + INITIAL_LOGIN_LOCKOUT_MS * attemptRecord.lockouts;
      }

      return Math.max(
        0,
        Math.ceil((attemptRecord.lockedUntil - Date.now()) / 1000)
      );
    };

    const failedLoginResponse = (status = 401) => {
      if (!LOGIN_LOCKOUT_ENABLED) {
        return res.status(status).json({
          success: false,
          message: status === 400
            ? "Password must be at least 8 characters"
            : "Invalid email or password",
        });
      }

      const retryAfterSeconds = recordFailedAttempt();

      if (retryAfterSeconds > 0) {
        res.set("Retry-After", String(retryAfterSeconds));
        return res.status(429).json({
          success: false,
          message: `Too many failed attempts. Try again in ${retryAfterSeconds} seconds.`,
          retryAfterSeconds,
        });
      }

      return res.status(status).json({
        success: false,
        message: status === 400
          ? "Password must be at least 8 characters"
          : "Invalid email or password",
      });
    };

    if (password.length < 8) {
      return failedLoginResponse(400);
    }

    // -------------------------------------------------
    // Find user
    // -------------------------------------------------

    const user =
      await prisma.user.findUnique({
        where: {
          email: normalizedEmail,
        },

        include: {
          student: true,
          teacher: true,
        },
      });

    if (!user) {
      return failedLoginResponse();
    }

    // -------------------------------------------------
    // Compare password
    // -------------------------------------------------

    const passwordMatch =
      await bcrypt.compare(
        password,
        user.password
      );

    if (!passwordMatch) {
      return failedLoginResponse();
    }

    failedLoginAttempts.delete(normalizedEmail);

    // -------------------------------------------------
    // Student ID
    // -------------------------------------------------

    let studentId = null;

    if (
      String(user.role).toUpperCase() ===
      "STUDENT"
    ) {
      if (!user.student) {
        return res.status(403).json({
          success: false,
          message:
            "Student account is not linked to a student profile",
        });
      }

      studentId = user.student.id;
    }

    // -------------------------------------------------
    // Generate token
    // -------------------------------------------------

    const token = generateToken(
      user,
      studentId
    );

    // -------------------------------------------------
    // Response
    // -------------------------------------------------

    return res.status(200).json({
      success: true,
      message: "Login successful",
      token,

      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        phone: user.phone,
      },

      ...(user.student && {
        student: {
          id: user.student.id,
          rollNumber:
            user.student.rollNumber,
          classId:
            user.student.classId,
          sectionId:
            user.student.sectionId,
        },
      }),

      ...(user.teacher && {
        teacher: {
          id: user.teacher.id,
          qualification:
            user.teacher.qualification,
          experience:
            user.teacher.experience,
        },
      }),
    });
  } catch (error) {
    console.error(
      "LOGIN ERROR:",
      error
    );

    return res.status(500).json({
      success: false,
      message:
        "Server error during login",
    });
  }
};

// =====================================================
// GET CURRENT USER
// =====================================================

const getMe = async (req, res) => {
  try {
    if (!req.user || !req.user.id) {
      return res.status(401).json({
        success: false,
        message: "Not authenticated",
      });
    }

    const user =
      await prisma.user.findUnique({
        where: {
          id: Number(req.user.id),
        },

        select: {
          id: true,
          name: true,
          email: true,
          role: true,
          phone: true,
          createdAt: true,

          student: {
            select: {
              id: true,
              rollNumber: true,
              dateOfBirth: true,
              gender: true,
              parentName: true,
              parentPhone: true,
              address: true,
              classId: true,
              sectionId: true,
            },
          },

          teacher: {
            select: {
              id: true,
              qualification: true,
              experience: true,
              address: true,
            },
          },
        },
      });

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User not found",
      });
    }

    return res.status(200).json({
      success: true,
      user,
    });
  } catch (error) {
    console.error(
      "GET ME ERROR:",
      error
    );

    return res.status(500).json({
      success: false,
      message: "Server error",
    });
  }
};

// =====================================================
// EXPORTS
// =====================================================

module.exports = {
  generateToken,
  register,
  login,
  getMe,
};