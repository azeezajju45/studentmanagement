(function () {
  const { StrictMode, useEffect, useMemo, useRef, useState } = React;
  const h = React.createElement;

  /* ------------------------------------------------------------------------ */
  /* Constants, Storage & Validation                                          */
  /* ------------------------------------------------------------------------ */

  const COURSES = [
    'Computer Science',
    'Data Science & AI',
    'Software Engineering',
    'Business Administration',
    'Mechanical Engineering',
    'Electrical Engineering',
    'Psychology',
    'Graphic Design',
    'Mathematics',
    'Biotechnology',
  ];

  const STORAGE_KEY = 'sms_students_v1';
  const TODAY_ISO = new Date().toISOString().split('T')[0];
  const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  const PHONE_REGEX = /^\+?[\d\s\-()]{7,18}$/;

  const SAMPLE_STUDENTS = [
    {
      id: 'sample-1',
      fullName: 'Aarav Patel',
      studentId: 'STU-2026-001',
      email: 'aarav.patel@campus.edu',
      phone: '+1 (555) 234-8910',
      course: 'Computer Science',
      dob: '2004-05-14',
      createdAt: '2026-09-01T09:00:00.000Z',
    },
    {
      id: 'sample-2',
      fullName: 'Maya Lin',
      studentId: 'STU-2026-002',
      email: 'maya.lin@campus.edu',
      phone: '+1 (555) 391-4420',
      course: 'Data Science & AI',
      dob: '2003-11-22',
      createdAt: '2026-09-02T10:30:00.000Z',
    },
    {
      id: 'sample-3',
      fullName: 'Liam O’Connor',
      studentId: 'STU-2026-003',
      email: 'liam.oconnor@campus.edu',
      phone: '+1 (555) 608-1174',
      course: 'Business Administration',
      dob: '2005-02-08',
      createdAt: '2026-09-03T14:15:00.000Z',
    },
    {
      id: 'sample-4',
      fullName: 'Sofia Rodriguez',
      studentId: 'STU-2026-004',
      email: 'sofia.rodriguez@campus.edu',
      phone: '+1 (555) 742-9053',
      course: 'Graphic Design',
      dob: '2004-08-30',
      createdAt: '2026-09-04T11:45:00.000Z',
    },
  ];

  function loadStudents() {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw === null) {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(SAMPLE_STUDENTS));
        return SAMPLE_STUDENTS;
      }
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return SAMPLE_STUDENTS;
    }
  }

  function saveStudents(students) {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(students));
    } catch {
      // Ignore storage quota or private-mode errors gracefully
    }
  }

  function normalizeStudentId(id) {
    return String(id ?? '').trim().toUpperCase();
  }

  function validateField(name, value, { students = [], editingId = null } = {}) {
    const trimmed = String(value ?? '').trim();

    switch (name) {
      case 'fullName': {
        if (!trimmed) return 'Full name is required.';
        if (trimmed.length < 2) return 'Full name must be at least 2 characters.';
        if (trimmed.length > 80) return 'Full name must be 80 characters or fewer.';
        return '';
      }
      case 'studentId': {
        if (!trimmed) return 'Student ID is required.';
        if (!/^[A-Za-z0-9_-]{3,20}$/.test(trimmed)) {
          return 'Use 3–20 letters, numbers, hyphens, or underscores.';
        }
        const normalized = normalizeStudentId(trimmed);
        const isDuplicate = students.some(
          (s) => s.id !== editingId && normalizeStudentId(s.studentId) === normalized
        );
        if (isDuplicate) {
          return `Student ID "${trimmed}" is already registered.`;
        }
        return '';
      }
      case 'email': {
        if (!trimmed) return 'Email address is required.';
        if (!EMAIL_REGEX.test(trimmed)) {
          return 'Enter a valid email address (e.g. name@university.edu).';
        }
        return '';
      }
      case 'phone': {
        if (!trimmed) return 'Phone number is required.';
        const digitsOnly = trimmed.replace(/\D/g, '');
        if (!PHONE_REGEX.test(trimmed) || digitsOnly.length < 7 || digitsOnly.length > 15) {
          return 'Enter a valid phone number (7–15 digits).';
        }
        return '';
      }
      case 'course': {
        if (!trimmed) return 'Please select a course.';
        return '';
      }
      case 'dob': {
        if (!trimmed) return 'Date of birth is required.';
        const parsed = new Date(`${trimmed}T00:00:00`);
        if (Number.isNaN(parsed.getTime())) {
          return 'Enter a valid date of birth.';
        }
        const today = new Date();
        today.setHours(0, 0, 0, 0);
        if (parsed > today) {
          return 'Date of birth cannot be in the future.';
        }
        if (parsed < new Date('1900-01-01T00:00:00')) {
          return 'Enter a date of birth after 1900.';
        }
        return '';
      }
      default:
        return '';
    }
  }

  function validateStudentForm(values, options = {}) {
    const fields = ['fullName', 'studentId', 'email', 'phone', 'course', 'dob'];
    const errors = {};
    for (const field of fields) {
      const error = validateField(field, values[field], options);
      if (error) errors[field] = error;
    }
    return errors;
  }

  function formatDate(isoDate) {
    if (!isoDate) return '—';
    const date = new Date(`${isoDate}T00:00:00`);
    if (Number.isNaN(date.getTime())) return isoDate;
    return date.toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  }

  function generateId() {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
      return crypto.randomUUID();
    }
    return `stu-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  }

  /* ------------------------------------------------------------------------ */
  /* Reusable Icons                                                           */
  /* ------------------------------------------------------------------------ */

  function GraduationCapIcon({ size = 24 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', { d: 'M22 10v6M2 10l10-5 10 5-10 5z' }),
      h('path', { d: 'M6 12v5c3 3 9 3 12 0v-5' })
    );
  }

  function SearchIcon({ size = 18 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('circle', { cx: 11, cy: 11, r: 8 }),
      h('path', { d: 'm21 21-4.3-4.3' })
    );
  }

  function UserPlusIcon({ size = 18 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', { d: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2' }),
      h('circle', { cx: 9, cy: 7, r: 4 }),
      h('line', { x1: 19, y1: 8, x2: 19, y2: 14 }),
      h('line', { x1: 22, y1: 11, x2: 16, y2: 11 })
    );
  }

  function EditIcon({ size = 16 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', { d: 'M12 20h9' }),
      h('path', { d: 'M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z' })
    );
  }

  function TrashIcon({ size = 16 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', { d: 'M3 6h18' }),
      h('path', { d: 'M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6' }),
      h('path', { d: 'M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2' })
    );
  }

  function CloseIcon({ size = 18 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', { d: 'M18 6 6 18' }),
      h('path', { d: 'm6 6 12 12' })
    );
  }

  function UsersIcon({ size = 36 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.75,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', { d: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2' }),
      h('circle', { cx: 9, cy: 7, r: 4 }),
      h('path', { d: 'M22 21v-2a4 4 0 0 0-3-3.87' }),
      h('path', { d: 'M16 3.13a4 4 0 0 1 0 7.75' })
    );
  }

  function AlertTriangleIcon({ size = 22 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', {
        d: 'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z',
      }),
      h('path', { d: 'M12 9v4' }),
      h('path', { d: 'M12 17h.01' })
    );
  }

  function CheckCircleIcon({ size = 18 }) {
    return h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 2,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
      },
      h('path', { d: 'M22 11.08V12a10 10 0 1 1-5.93-9.14' }),
      h('polyline', { points: '22 4 12 14.01 9 11.01' })
    );
  }

  /* ------------------------------------------------------------------------ */
  /* Reusable UI Components                                                   */
  /* ------------------------------------------------------------------------ */

  function Header({ totalStudents, filteredCount, isFiltered }) {
    return h(
      'header',
      { className: 'app-header' },
      h(
        'div',
        { className: 'app-header__inner' },
        h(
          'div',
          { className: 'app-header__brand' },
          h('div', { className: 'app-header__logo' }, h(GraduationCapIcon, { size: 26 })),
          h(
            'div',
            null,
            h('h1', { className: 'app-header__title' }, 'CampusRoster'),
            h(
              'p',
              { className: 'app-header__subtitle' },
              'Student Registration & Management Portal'
            )
          )
        ),
        h(
          'div',
          { className: 'app-header__stats', 'aria-live': 'polite' },
          h(
            'div',
            { className: 'stat-pill' },
            h('span', { className: 'stat-pill__value' }, totalStudents),
            h(
              'span',
              { className: 'stat-pill__label' },
              totalStudents === 1 ? 'Student Registered' : 'Students Registered'
            )
          ),
          isFiltered &&
            h(
              'div',
              { className: 'stat-pill stat-pill--accent' },
              h('span', { className: 'stat-pill__value' }, filteredCount),
              h('span', { className: 'stat-pill__label' }, 'Matching')
            )
        )
      )
    );
  }

  const INITIAL_VALUES = {
    fullName: '',
    studentId: '',
    email: '',
    phone: '',
    course: '',
    dob: '',
  };

  function getInitialValues(editingStudent) {
    if (!editingStudent) return INITIAL_VALUES;
    return {
      fullName: editingStudent.fullName ?? '',
      studentId: editingStudent.studentId ?? '',
      email: editingStudent.email ?? '',
      phone: editingStudent.phone ?? '',
      course: editingStudent.course ?? '',
      dob: editingStudent.dob ?? '',
    };
  }

  function StudentForm({
    students,
    editingStudent,
    onSaveStudent,
    onCancelEdit,
    formRef,
  }) {
    const [values, setValues] = useState(() => getInitialValues(editingStudent));
    const [errors, setErrors] = useState({});
    const [touched, setTouched] = useState({});

    const isEditing = Boolean(editingStudent);
    const validationOptions = {
      students,
      editingId: editingStudent ? editingStudent.id : null,
    };

    function handleChange(e) {
      const { name, value } = e.target;
      setValues((prev) => ({ ...prev, [name]: value }));
      if (touched[name]) {
        const fieldError = validateField(name, value, validationOptions);
        setErrors((prev) => ({ ...prev, [name]: fieldError }));
      }
    }

    function handleBlur(e) {
      const { name, value } = e.target;
      setTouched((prev) => ({ ...prev, [name]: true }));
      const fieldError = validateField(name, value, validationOptions);
      setErrors((prev) => ({ ...prev, [name]: fieldError }));
    }

    function handleSubmit(e) {
      e.preventDefault();
      const nextErrors = validateStudentForm(values, validationOptions);
      if (Object.keys(nextErrors).length > 0) {
        setErrors(nextErrors);
        setTouched({
          fullName: true,
          studentId: true,
          email: true,
          phone: true,
          course: true,
          dob: true,
        });
        return;
      }

      onSaveStudent({
        fullName: values.fullName.trim(),
        studentId: values.studentId.trim(),
        email: values.email.trim(),
        phone: values.phone.trim(),
        course: values.course.trim(),
        dob: values.dob,
      });

      if (!isEditing) {
        setValues(INITIAL_VALUES);
        setErrors({});
        setTouched({});
      }
    }

    function handleReset() {
      if (isEditing) {
        onCancelEdit();
      } else {
        setValues(INITIAL_VALUES);
        setErrors({});
        setTouched({});
      }
    }

    function renderError(fieldName) {
      if (!errors[fieldName]) return null;
      return h(
        'p',
        { id: `${fieldName}-error`, className: 'form-error', role: 'alert' },
        errors[fieldName]
      );
    }

    return h(
      'section',
      {
        ref: formRef,
        className: `card form-card ${isEditing ? 'form-card--editing' : ''}`,
        'aria-labelledby': 'student-form-heading',
      },
      h(
        'div',
        { className: 'form-card__header' },
        h(
          'div',
          { className: 'form-card__title-row' },
          h(
            'span',
            { className: `form-card__badge ${isEditing ? 'is-editing' : ''}` },
            isEditing ? h(EditIcon, { size: 16 }) : h(UserPlusIcon, { size: 16 })
          ),
          h(
            'div',
            null,
            h(
              'h2',
              { id: 'student-form-heading', className: 'card-title' },
              isEditing ? 'Edit Student Details' : 'Register New Student'
            ),
            h(
              'p',
              { className: 'card-subtitle' },
              isEditing
                ? `Updating record for ${editingStudent.fullName}`
                : 'Fill in all required fields to enroll a student.'
            )
          )
        )
      ),
      h(
        'form',
        { className: 'student-form', onSubmit: handleSubmit, noValidate: true },
        h(
          'div',
          { className: 'form-grid' },
          h(
            'div',
            { className: 'form-field form-field--full' },
            h(
              'label',
              { htmlFor: 'fullName', className: 'form-label' },
              'Full Name ',
              h('span', { className: 'required-mark', 'aria-hidden': 'true' }, '*')
            ),
            h('input', {
              id: 'fullName',
              name: 'fullName',
              type: 'text',
              className: `form-input ${errors.fullName ? 'is-invalid' : ''}`,
              placeholder: 'e.g. Jordan Taylor',
              value: values.fullName,
              onChange: handleChange,
              onBlur: handleBlur,
              'aria-invalid': Boolean(errors.fullName),
              'aria-describedby': errors.fullName ? 'fullName-error' : undefined,
              required: true,
            }),
            renderError('fullName')
          ),
          h(
            'div',
            { className: 'form-field' },
            h(
              'label',
              { htmlFor: 'studentId', className: 'form-label' },
              'Student ID ',
              h('span', { className: 'required-mark', 'aria-hidden': 'true' }, '*')
            ),
            h('input', {
              id: 'studentId',
              name: 'studentId',
              type: 'text',
              className: `form-input ${errors.studentId ? 'is-invalid' : ''}`,
              placeholder: 'e.g. STU-2026-005',
              value: values.studentId,
              onChange: handleChange,
              onBlur: handleBlur,
              'aria-invalid': Boolean(errors.studentId),
              'aria-describedby': errors.studentId ? 'studentId-error' : undefined,
              required: true,
            }),
            renderError('studentId')
          ),
          h(
            'div',
            { className: 'form-field' },
            h(
              'label',
              { htmlFor: 'dob', className: 'form-label' },
              'Date of Birth ',
              h('span', { className: 'required-mark', 'aria-hidden': 'true' }, '*')
            ),
            h('input', {
              id: 'dob',
              name: 'dob',
              type: 'date',
              max: TODAY_ISO,
              min: '1900-01-01',
              className: `form-input ${errors.dob ? 'is-invalid' : ''}`,
              value: values.dob,
              onChange: handleChange,
              onBlur: handleBlur,
              'aria-invalid': Boolean(errors.dob),
              'aria-describedby': errors.dob ? 'dob-error' : undefined,
              required: true,
            }),
            renderError('dob')
          ),
          h(
            'div',
            { className: 'form-field form-field--full' },
            h(
              'label',
              { htmlFor: 'email', className: 'form-label' },
              'Email Address ',
              h('span', { className: 'required-mark', 'aria-hidden': 'true' }, '*')
            ),
            h('input', {
              id: 'email',
              name: 'email',
              type: 'email',
              className: `form-input ${errors.email ? 'is-invalid' : ''}`,
              placeholder: 'e.g. jordan.taylor@campus.edu',
              value: values.email,
              onChange: handleChange,
              onBlur: handleBlur,
              'aria-invalid': Boolean(errors.email),
              'aria-describedby': errors.email ? 'email-error' : undefined,
              required: true,
            }),
            renderError('email')
          ),
          h(
            'div',
            { className: 'form-field' },
            h(
              'label',
              { htmlFor: 'phone', className: 'form-label' },
              'Phone Number ',
              h('span', { className: 'required-mark', 'aria-hidden': 'true' }, '*')
            ),
            h('input', {
              id: 'phone',
              name: 'phone',
              type: 'tel',
              className: `form-input ${errors.phone ? 'is-invalid' : ''}`,
              placeholder: 'e.g. +1 (555) 123-4567',
              value: values.phone,
              onChange: handleChange,
              onBlur: handleBlur,
              'aria-invalid': Boolean(errors.phone),
              'aria-describedby': errors.phone ? 'phone-error' : undefined,
              required: true,
            }),
            renderError('phone')
          ),
          h(
            'div',
            { className: 'form-field' },
            h(
              'label',
              { htmlFor: 'course', className: 'form-label' },
              'Course ',
              h('span', { className: 'required-mark', 'aria-hidden': 'true' }, '*')
            ),
            h(
              'select',
              {
                id: 'course',
                name: 'course',
                className: `form-input form-select ${errors.course ? 'is-invalid' : ''}`,
                value: values.course,
                onChange: handleChange,
                onBlur: handleBlur,
                'aria-invalid': Boolean(errors.course),
                'aria-describedby': errors.course ? 'course-error' : undefined,
                required: true,
              },
              h('option', { value: '' }, 'Select a course...'),
              COURSES.map((courseName) =>
                h('option', { key: courseName, value: courseName }, courseName)
              )
            ),
            renderError('course')
          )
        ),
        h(
          'div',
          { className: 'form-actions' },
          h(
            'button',
            { type: 'submit', className: 'btn btn--primary' },
            isEditing ? 'Save Changes' : 'Register Student'
          ),
          h(
            'button',
            { type: 'button', className: 'btn btn--secondary', onClick: handleReset },
            isEditing ? 'Cancel Edit' : 'Clear Form'
          )
        )
      )
    );
  }

  function SearchBar({ value, onChange, resultCount, totalCount }) {
    return h(
      'div',
      { className: 'search-bar', role: 'search' },
      h(
        'label',
        { htmlFor: 'student-search', className: 'sr-only' },
        'Search students by name, student ID, email, or course'
      ),
      h(
        'div',
        { className: 'search-bar__input-wrap' },
        h('span', { className: 'search-bar__icon' }, h(SearchIcon, { size: 18 })),
        h('input', {
          id: 'student-search',
          type: 'search',
          className: 'search-bar__input',
          placeholder: 'Search by name, student ID, email, or course...',
          value: value,
          onChange: (e) => onChange(e.target.value),
        }),
        value &&
          h(
            'button',
            {
              type: 'button',
              className: 'search-bar__clear',
              onClick: () => onChange(''),
              'aria-label': 'Clear search',
            },
            h(CloseIcon, { size: 16 })
          )
      ),
      value.trim() !== '' &&
        h(
          'p',
          { className: 'search-bar__meta', 'aria-live': 'polite' },
          'Showing ',
          h('strong', null, resultCount),
          ' of ',
          h('strong', null, totalCount),
          ' ',
          totalCount === 1 ? 'student' : 'students'
        )
    );
  }

  function StudentTable({
    students,
    editingStudentId,
    onEditStudent,
    onRequestDelete,
  }) {
    return h(
      React.Fragment,
      null,
      h(
        'div',
        { className: 'table-responsive' },
        h(
          'table',
          { className: 'student-table' },
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              h('th', { scope: 'col', className: 'col-sno' }, 'S.No.'),
              h('th', { scope: 'col' }, 'Student'),
              h('th', { scope: 'col' }, 'Student ID'),
              h('th', { scope: 'col' }, 'Contact'),
              h('th', { scope: 'col' }, 'Course'),
              h('th', { scope: 'col' }, 'Date of Birth'),
              h('th', { scope: 'col', className: 'col-actions' }, 'Actions')
            )
          ),
          h(
            'tbody',
            null,
            students.map((student, index) => {
              const isBeingEdited = student.id === editingStudentId;
              return h(
                'tr',
                {
                  key: student.id,
                  className: isBeingEdited ? 'is-editing-row' : undefined,
                },
                h('td', { className: 'col-sno' }, h('span', { className: 'sno-badge' }, index + 1)),
                h(
                  'td',
                  null,
                  h(
                    'div',
                    { className: 'student-name-cell' },
                    h(
                      'span',
                      { className: 'student-avatar', 'aria-hidden': 'true' },
                      student.fullName.charAt(0).toUpperCase()
                    ),
                    h('span', { className: 'student-name' }, student.fullName)
                  )
                ),
                h('td', null, h('span', { className: 'id-badge' }, student.studentId)),
                h(
                  'td',
                  null,
                  h(
                    'div',
                    { className: 'contact-cell' },
                    h(
                      'a',
                      { href: `mailto:${student.email}`, className: 'contact-email' },
                      student.email
                    ),
                    h('span', { className: 'contact-phone' }, student.phone)
                  )
                ),
                h('td', null, h('span', { className: 'course-badge' }, student.course)),
                h('td', { className: 'dob-cell' }, formatDate(student.dob)),
                h(
                  'td',
                  { className: 'col-actions' },
                  h(
                    'div',
                    { className: 'row-actions' },
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'btn-icon btn-icon--edit',
                        onClick: () => onEditStudent(student),
                        'aria-label': `Edit ${student.fullName}`,
                        title: 'Edit student',
                      },
                      h(EditIcon, { size: 16 }),
                      h('span', { className: 'btn-icon__text' }, 'Edit')
                    ),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'btn-icon btn-icon--delete',
                        onClick: () => onRequestDelete(student),
                        'aria-label': `Delete ${student.fullName}`,
                        title: 'Delete student',
                      },
                      h(TrashIcon, { size: 16 }),
                      h('span', { className: 'btn-icon__text' }, 'Delete')
                    )
                  )
                )
              );
            })
          )
        )
      ),
      h(
        'ul',
        { className: 'student-cards', 'aria-label': 'Registered students' },
        students.map((student, index) => {
          const isBeingEdited = student.id === editingStudentId;
          return h(
            'li',
            {
              key: student.id,
              className: `student-card ${isBeingEdited ? 'is-editing-row' : ''}`,
            },
            h(
              'div',
              { className: 'student-card__top' },
              h(
                'div',
                { className: 'student-name-cell' },
                h('span', { className: 'sno-badge' }, `#${index + 1}`),
                h(
                  'span',
                  { className: 'student-avatar', 'aria-hidden': 'true' },
                  student.fullName.charAt(0).toUpperCase()
                ),
                h(
                  'div',
                  null,
                  h('h3', { className: 'student-name' }, student.fullName),
                  h('span', { className: 'id-badge' }, student.studentId)
                )
              ),
              h('span', { className: 'course-badge' }, student.course)
            ),
            h(
              'dl',
              { className: 'student-card__details' },
              h(
                'div',
                null,
                h('dt', null, 'Email'),
                h(
                  'dd',
                  null,
                  h(
                    'a',
                    { href: `mailto:${student.email}`, className: 'contact-email' },
                    student.email
                  )
                )
              ),
              h('div', null, h('dt', null, 'Phone'), h('dd', null, student.phone)),
              h(
                'div',
                null,
                h('dt', null, 'Date of Birth'),
                h('dd', null, formatDate(student.dob))
              )
            ),
            h(
              'div',
              { className: 'student-card__actions' },
              h(
                'button',
                {
                  type: 'button',
                  className: 'btn btn--secondary btn--sm',
                  onClick: () => onEditStudent(student),
                },
                h(EditIcon, { size: 15 }),
                'Edit'
              ),
              h(
                'button',
                {
                  type: 'button',
                  className: 'btn btn--danger-outline btn--sm',
                  onClick: () => onRequestDelete(student),
                },
                h(TrashIcon, { size: 15 }),
                'Delete'
              )
            )
          );
        })
      )
    );
  }

  function EmptyState({ hasSearchQuery, searchQuery, onClearSearch }) {
    if (hasSearchQuery) {
      return h(
        'div',
        { className: 'empty-state', role: 'status' },
        h('div', { className: 'empty-state__icon' }, h(SearchIcon, { size: 32 })),
        h('h3', { className: 'empty-state__title' }, 'No matching students found'),
        h(
          'p',
          { className: 'empty-state__text' },
          'No records matched “',
          h('strong', null, searchQuery),
          '”. Try searching by a different name, student ID, email, or course.'
        ),
        h(
          'button',
          { type: 'button', className: 'btn btn--secondary', onClick: onClearSearch },
          'Clear search'
        )
      );
    }

    return h(
      'div',
      { className: 'empty-state', role: 'status' },
      h('div', { className: 'empty-state__icon' }, h(UsersIcon, { size: 36 })),
      h('h3', { className: 'empty-state__title' }, 'No students registered yet'),
      h(
        'p',
        { className: 'empty-state__text' },
        'Use the registration form to add your first student. Registered records are automatically saved in your browser.'
      )
    );
  }

  function ConfirmModal({ student, onConfirm, onCancel }) {
    const cancelBtnRef = useRef(null);

    useEffect(() => {
      if (!student) return undefined;
      if (cancelBtnRef.current) cancelBtnRef.current.focus();

      function handleKeyDown(e) {
        if (e.key === 'Escape') onCancel();
      }
      window.addEventListener('keydown', handleKeyDown);
      return () => window.removeEventListener('keydown', handleKeyDown);
    }, [student, onCancel]);

    if (!student) return null;

    return h(
      'div',
      {
        className: 'modal-backdrop',
        role: 'presentation',
        onClick: (e) => {
          if (e.target === e.currentTarget) onCancel();
        },
      },
      h(
        'div',
        {
          className: 'modal-dialog',
          role: 'alertdialog',
          'aria-modal': 'true',
          'aria-labelledby': 'confirm-delete-title',
          'aria-describedby': 'confirm-delete-desc',
        },
        h('div', { className: 'modal-dialog__icon' }, h(AlertTriangleIcon, { size: 24 })),
        h(
          'h2',
          { id: 'confirm-delete-title', className: 'modal-dialog__title' },
          'Delete Student Record?'
        ),
        h(
          'p',
          { id: 'confirm-delete-desc', className: 'modal-dialog__desc' },
          'Are you sure you want to remove ',
          h('strong', null, student.fullName),
          ' (',
          h('span', { className: 'mono' }, student.studentId),
          ')? This action cannot be undone.'
        ),
        h(
          'div',
          { className: 'modal-dialog__actions' },
          h(
            'button',
            {
              ref: cancelBtnRef,
              type: 'button',
              className: 'btn btn--secondary',
              onClick: onCancel,
            },
            'Cancel'
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'btn btn--danger',
              onClick: () => onConfirm(student.id),
            },
            'Delete Student'
          )
        )
      )
    );
  }

  function Toast({ message, onDismiss }) {
    if (!message) return null;

    return h(
      'div',
      { className: 'toast', role: 'status', 'aria-live': 'polite' },
      h('span', { className: 'toast__icon' }, h(CheckCircleIcon, { size: 18 })),
      h('span', { className: 'toast__message' }, message),
      h(
        'button',
        {
          type: 'button',
          className: 'toast__close',
          onClick: onDismiss,
          'aria-label': 'Dismiss notification',
        },
        h(CloseIcon, { size: 16 })
      )
    );
  }

  /* ------------------------------------------------------------------------ */
  /* Main Application                                                         */
  /* ------------------------------------------------------------------------ */

  function App() {
    const [students, setStudents] = useState(() => loadStudents());
    const [searchQuery, setSearchQuery] = useState('');
    const [editingStudent, setEditingStudent] = useState(null);
    const [studentToDelete, setStudentToDelete] = useState(null);
    const [toastMessage, setToastMessage] = useState('');

    const formRef = useRef(null);

    useEffect(() => {
      saveStudents(students);
    }, [students]);

    useEffect(() => {
      if (!toastMessage) return undefined;
      const timer = window.setTimeout(() => setToastMessage(''), 3500);
      return () => window.clearTimeout(timer);
    }, [toastMessage]);

    const filteredStudents = useMemo(() => {
      const query = searchQuery.trim().toLowerCase();
      if (!query) return students;
      return students.filter(
        (student) =>
          student.fullName.toLowerCase().includes(query) ||
          student.studentId.toLowerCase().includes(query) ||
          student.email.toLowerCase().includes(query) ||
          student.course.toLowerCase().includes(query)
      );
    }, [students, searchQuery]);

    function handleSaveStudent(studentData) {
      if (editingStudent) {
        setStudents((prev) =>
          prev.map((student) =>
            student.id === editingStudent.id ? { ...student, ...studentData } : student
          )
        );
        setToastMessage(`Updated details for ${studentData.fullName}.`);
        setEditingStudent(null);
        return;
      }

      const newStudent = {
        id: generateId(),
        ...studentData,
        createdAt: new Date().toISOString(),
      };
      setStudents((prev) => [...prev, newStudent]);
      setToastMessage(`Registered ${studentData.fullName} (${studentData.studentId}).`);
    }

    function handleEditStudent(student) {
      setEditingStudent(student);
      if (formRef.current) {
        formRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }

    function handleConfirmDelete(studentId) {
      const target = students.find((s) => s.id === studentId);
      setStudents((prev) => prev.filter((s) => s.id !== studentId));
      if (editingStudent && editingStudent.id === studentId) {
        setEditingStudent(null);
      }
      setStudentToDelete(null);
      if (target) {
        setToastMessage(`Removed ${target.fullName} from the roster.`);
      }
    }

    const hasSearchQuery = searchQuery.trim() !== '';

    return h(
      'div',
      { className: 'app-shell' },
      h('a', { href: '#main-content', className: 'skip-link' }, 'Skip to main content'),
      h(Header, {
        totalStudents: students.length,
        filteredCount: filteredStudents.length,
        isFiltered: hasSearchQuery,
      }),
      h(
        'main',
        { id: 'main-content', className: 'main-container' },
        h(
          'div',
          { className: 'layout-grid' },
          h(
            'aside',
            { className: 'layout-sidebar' },
            h(StudentForm, {
              key: editingStudent ? editingStudent.id : 'new',
              students: students,
              editingStudent: editingStudent,
              onSaveStudent: handleSaveStudent,
              onCancelEdit: () => setEditingStudent(null),
              formRef: formRef,
            })
          ),
          h(
            'section',
            {
              className: 'layout-content card directory-card',
              'aria-labelledby': 'directory-heading',
            },
            h(
              'div',
              { className: 'directory-header' },
              h(
                'div',
                null,
                h('h2', { id: 'directory-heading', className: 'card-title' }, 'Registered Students'),
                h(
                  'p',
                  { className: 'card-subtitle' },
                  'Search, review, edit, or remove student records.'
                )
              )
            ),
            h(SearchBar, {
              value: searchQuery,
              onChange: setSearchQuery,
              resultCount: filteredStudents.length,
              totalCount: students.length,
            }),
            filteredStudents.length > 0
              ? h(StudentTable, {
                  students: filteredStudents,
                  editingStudentId: editingStudent ? editingStudent.id : null,
                  onEditStudent: handleEditStudent,
                  onRequestDelete: setStudentToDelete,
                })
              : h(EmptyState, {
                  hasSearchQuery: hasSearchQuery,
                  searchQuery: searchQuery,
                  onClearSearch: () => setSearchQuery(''),
                })
          )
        )
      ),
      h(ConfirmModal, {
        student: studentToDelete,
        onConfirm: handleConfirmDelete,
        onCancel: () => setStudentToDelete(null),
      }),
      h(Toast, {
        message: toastMessage,
        onDismiss: () => setToastMessage(''),
      })
    );
  }

  const root = ReactDOM.createRoot(document.getElementById('root'));
  root.render(h(StrictMode, null, h(App)));
})();
